//! The records that a set of zones leaves free for the copy of a local root.
//!
//! The copy of a local root is in no set: it feeds the walk of the resolver, and no zone of a set
//! holds it. Its records still count with the records of the set toward [`MAX_SET_RECORDS`]
//! (crate::MAX_SET_RECORDS), whichever part changes. So a set holds a [`RecordReserve`], a count
//! that its owner sets, and every budget of the set starts from it. Each set that derives from
//! another shares the same cell, so the owner sets the count once, under its own lock, and every
//! set that it builds after that reads the new count with no new set published. A set that
//! derives from none takes a cell of its own at 0, and its owner attaches the shared cell to it
//! with [`Zones::with_reserve`].

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::{Budget, UncheckedZones, ZoneError, Zones};

/// A shared count of the records that a set leaves free for the copy of a local root. Two sets
/// that serve the same compare equal whatever count they leave free, so its equality always
/// holds. [`RecordReserve::is`] tells two cells apart.
#[derive(Clone, Default)]
pub struct RecordReserve(Arc<AtomicUsize>);

impl RecordReserve {
    /// A cell of its own, at 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Leave `records` free in each set that shares this cell. The owner sets it under its own
    /// lock, which orders it before each check that it runs after.
    pub fn set(&self, records: usize) {
        self.0.store(records, Ordering::Relaxed);
    }

    /// The records left free.
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// Whether `other` is this very cell.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl PartialEq for RecordReserve {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RecordReserve {}

impl std::fmt::Debug for RecordReserve {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_tuple("RecordReserve").field(&self.get()).finish()
    }
}

impl Budget {
    /// A budget with the records that `reserve` leaves free spent already.
    pub(crate) fn reserved(reserve: &RecordReserve) -> Self {
        Self::with_root(reserve.get())
    }

    /// A budget with `root`, the records of the copy of a local root, spent already.
    pub(crate) fn with_root(root: usize) -> Self {
        Self {
            records: root,
            names: 0,
            root,
        }
    }
}

impl Budget {
    /// The refusal of a budget past the bound of the records: with the records of the copy of
    /// the local root named, where it holds some.
    pub(crate) fn past_records(&self) -> ZoneError {
        match self.root {
            0 => ZoneError::TooManySetRecords {
                records: self.records,
                limit: crate::MAX_SET_RECORDS,
            },
            root => ZoneError::TooManySetRecordsWithRoot {
                records: self.records,
                root,
                limit: crate::MAX_SET_RECORDS,
            },
        }
    }
}

impl Zones {
    /// The set of these zones of an operator, each perhaps shared with another set, with the zones
    /// this build serves itself, sharing `reserve`, whose count its budget starts from. Every
    /// refusal of a set is here: the count, the budget, the rules of the names
    /// ([`Zones::unchecked`]) and the rules of the records ([`UncheckedZones::check`]), in that
    /// order.
    pub(crate) fn from_shared(
        zones: Vec<Arc<crate::Zone>>,
        served: crate::Served,
        reserve: &RecordReserve,
    ) -> Result<Self, ZoneError> {
        let mut set = Self::from_shared_after(zones, served, Budget::reserved(reserve))?;
        set.reserve = reserve.clone();
        Ok(set)
    }

    /// The cell of the records that this set leaves free.
    pub fn reserve(&self) -> &RecordReserve {
        &self.reserve
    }

    /// This set with `reserve` as its cell, which every set that derives from it then shares. No
    /// rule runs again: the next check of a set reads the count.
    #[must_use]
    pub fn with_reserve(&self, reserve: &RecordReserve) -> Self {
        let mut set = self.clone();
        set.reserve = reserve.clone();
        set
    }

    /// Whether the zones of an operator of this set and `records`, the records of a copy of the
    /// local root in place of the count that the cell leaves free, fit the budget of a set. The
    /// load and the start of a local root ask this before they write, so a copy that replaces the
    /// one before counts once.
    ///
    /// # Errors
    ///
    /// [`ZoneError::TooManySetRecordsWithRoot`] past [`crate::MAX_SET_RECORDS`], and
    /// [`ZoneError::TooManySetNames`] past the bound of the names.
    pub fn room_for(&self, records: usize) -> Result<(), ZoneError> {
        let mut budget = Budget::with_root(records);
        Self::spend(&mut budget, &self.zones)
    }
}

impl UncheckedZones {
    /// The cell of the records that this set leaves free.
    pub fn reserve(&self) -> &RecordReserve {
        &self.0.reserve
    }

    /// This set with `reserve` as its cell, as [`Zones::with_reserve`] sets it, still unchecked.
    #[must_use]
    pub fn with_reserve(&self, reserve: &RecordReserve) -> Self {
        Self(self.0.with_reserve(reserve))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
