//! The stamp of a copy: the primary that sent it, the transport of its transfer, the end of its
//! transfer, and the last check that found it current. The API reads it from the zone of a set
//! ([`Zone::copy_stamp`]), so the read takes no lock of the task that loads and checks the copy.
//!
//! The primary, the transport and the end of the transfer are fixed for a copy, so a check keeps
//! the transport of the load. The last check moves at each check that works, in a cell of its own
//! that every clone of the stamp shares, as the deadline does
//! ([`CopyDeadline`](super::CopyDeadline)). So a check moves it with no publish, and a reader takes
//! no lock. The cell holds whole seconds. A check moves the deadline first and the last check next,
//! which it stores with release order, and a reader takes the last check with acquire order before
//! it reads the deadline. So a read that shows the last check of a check shows its deadline too,
//! and a read while a check ends shows at most the deadline of that check beside the last check
//! before it.
//!
//! A last check is never before the transfer that the copy on the disk names, its floor, as the
//! reader of `secondary.checked` counts it. The floor is the end of the transfer of the copy, and a
//! whole transfer that keeps the copy at the same serial raises it to its own end, which the header
//! on the disk then names ([`CopyStamp::raise_floor`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::SystemTime;

use super::Copy;
use super::over::StoredOver;
use super::timers::{moment, whole_seconds};
use crate::Zone;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The stamp of a copy (the module documentation). Two stamps are equal where they name the same
/// primary, the same transport and the same transfer, and share one cell of the last check.
#[derive(Clone)]
pub struct CopyStamp {
    from: SocketAddr,
    over: StoredOver,
    transferred: u64,
    cells: Arc<Cells>,
}

/// The cells of a stamp that every clone shares, each in whole seconds.
struct Cells {
    /// The last check.
    checked: AtomicU64,
    /// The earliest last check: the end of the transfer that the copy on the disk names.
    floor: AtomicU64,
    /// Whether the copy loaded with no verification of its ZONEMD.
    unverified: AtomicBool,
    /// Whether DNSSEC proved the ZONEMD that the digest of the copy matched.
    authenticated: AtomicBool,
}

impl PartialEq for CopyStamp {
    fn eq(&self, other: &Self) -> bool {
        self.from == other.from
            && self.over == other.over
            && self.transferred == other.transferred
            && Arc::ptr_eq(&self.cells, &other.cells)
    }
}

impl Eq for CopyStamp {}

impl CopyStamp {
    /// The stamp of a copy that `from` sent over `over` in a transfer that ended at `transferred`,
    /// last found current at `checked`, in whole seconds. A check before the transfer counts as the
    /// transfer ([`CopyStamp::set_checked`]).
    pub fn new(
        from: SocketAddr,
        over: StoredOver,
        transferred: SystemTime,
        checked: SystemTime,
    ) -> Self {
        let transferred = whole_seconds(transferred);
        Self {
            from,
            over,
            transferred,
            cells: Arc::new(Cells {
                checked: AtomicU64::new(whole_seconds(checked).max(transferred)),
                floor: AtomicU64::new(transferred),
                unverified: AtomicBool::new(false),
                authenticated: AtomicBool::new(false),
            }),
        }
    }

    /// The primary that sent the copy.
    pub fn from(&self) -> SocketAddr {
        self.from
    }

    /// The transport of the transfer of the copy, which no check moves.
    pub fn over(&self) -> StoredOver {
        self.over
    }

    /// The end of the transfer of the copy, in whole seconds.
    pub fn transferred(&self) -> SystemTime {
        moment(self.transferred)
    }

    /// The last check that found the copy current, or its transfer, in whole seconds.
    ///
    /// The load takes acquire order: a caller that reads the deadline of the copy after it reads a
    /// deadline at least as late as the one that the same check set.
    pub fn checked(&self) -> SystemTime {
        moment(self.cells.checked.load(Ordering::Acquire))
    }

    /// Set the last check to `at`, in whole seconds, for every holder of the cell, after the
    /// deadline of the same check. A moment before the floor, which a clock that stepped back
    /// gives, counts as the floor, as the reader of `secondary.checked` on the disk counts it.
    pub fn set_checked(&self, at: SystemTime) {
        let floor = self.cells.floor.load(Ordering::Relaxed);
        self.cells
            .checked
            .store(whole_seconds(at).max(floor), Ordering::Release);
    }

    /// Raise the floor of the last check to `at`, in whole seconds, where `at` is later: a whole
    /// transfer at the same serial that keeps the copy puts its own end in the header on the disk,
    /// and a later check before that end counts for nothing there. The primary and the end of the
    /// transfer that the stamp names stay, and so does its transport.
    pub fn raise_floor(&self, at: SystemTime) {
        self.cells
            .floor
            .fetch_max(whole_seconds(at), Ordering::Relaxed);
    }

    /// Whether the mark of the copy is `off`: `zonemd` was `off` at the transfer that the copy on
    /// the disk names, so nothing verified its ZONEMD. A later `zonemd` does not change it, and a
    /// verified transfer that keeps the copy does.
    pub fn unverified(&self) -> bool {
        self.cells.unverified.load(Ordering::Relaxed)
    }

    /// Set [`CopyStamp::unverified`] for every holder of the stamp, from the mark that the header
    /// of the copy on the disk holds.
    pub fn set_unverified(&self, unverified: bool) {
        self.cells.unverified.store(unverified, Ordering::Relaxed);
    }

    /// Whether each record of the copy is a fact: a ZONEMD that DNSSEC proved from the DS set of
    /// the parent matched the digest of the copy. A copy that a start read says no, until its next
    /// transfer.
    pub fn authenticated(&self) -> bool {
        self.cells.authenticated.load(Ordering::Relaxed)
    }

    /// Set [`CopyStamp::authenticated`] for every holder of the stamp.
    pub fn set_authenticated(&self, authenticated: bool) {
        self.cells
            .authenticated
            .store(authenticated, Ordering::Relaxed);
    }
}

impl core::fmt::Debug for CopyStamp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CopyStamp")
            .field("from", &self.from)
            .field("over", &self.over)
            .field("transferred", &self.transferred)
            .field("checked", &self.cells.checked.load(Ordering::Relaxed))
            .field("floor", &self.cells.floor.load(Ordering::Relaxed))
            .field("unverified", &self.unverified())
            .field("authenticated", &self.authenticated())
            .finish()
    }
}

impl Copy {
    /// This copy with `stamp` as the stamp that its zone carries ([`Zone::copy_stamp`]). Where the
    /// zone holds this very stamp already, the copy is the same. Else the zone is changed in place
    /// where nothing else holds it, and cloned where a set or another copy shares it, as
    /// [`Copy::with_deadline`] does.
    pub fn with_stamp(self, stamp: &CopyStamp) -> Self {
        if self.zone.stamp.as_ref() == Some(stamp) {
            return self;
        }
        let mut zone = Arc::unwrap_or_clone(self.zone);
        zone.stamp = Some(stamp.clone());
        Self {
            zone: Arc::new(zone),
            received: self.received,
        }
    }
}

impl Zone {
    /// The stamp of the copy that this zone serves or served, where `config` gave it one
    /// ([`Copy::with_stamp`]). A stopped copy keeps it. `None` for every other zone, and for a
    /// secondary that holds no copy.
    pub fn copy_stamp(&self) -> Option<&CopyStamp> {
        self.stamp.as_ref()
    }
}
