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

use crate::{Origin, UncheckedZones, Zone, ZoneError, ZoneId, Zones};

/// A shared count of the records that a set leaves free for the copy of a local root. Two sets
/// that serve the same compare equal whatever count they leave free, so its equality always
/// holds. [`RecordReserve::is`] tells two cells apart.
#[derive(Clone, Default)]
pub struct RecordReserve(Arc<Left>);

#[derive(Default)]
struct Left {
    root: AtomicUsize,
    /// What the signed versions that a row can name already add to the zones that serve.
    pending: AtomicUsize,
}

impl RecordReserve {
    /// A cell of its own, at 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Leave `records` free in each set that shares this cell. The owner sets it under its own
    /// lock, which orders it before each check that it runs after.
    pub fn set(&self, records: usize) {
        self.0.root.store(records, Ordering::Relaxed);
    }

    /// Leave `records` more free, beside those of [`RecordReserve::set`]: what the signed versions
    /// whose commit has no known end add to the zones that serve. Each of them can be the one that
    /// has to serve next. The owner sets it as it does the other count.
    pub fn set_pending(&self, records: usize) {
        self.0.pending.store(records, Ordering::Relaxed);
    }

    /// The records left free for those versions.
    pub fn pending(&self) -> usize {
        self.0.pending.load(Ordering::Relaxed)
    }

    /// The records left free for the copy of a local root.
    pub fn get(&self) -> usize {
        self.0.root.load(Ordering::Relaxed)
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

/// What the zones of an operator spend of [`crate::MAX_SET_RECORDS`] and
/// [`crate::MAX_SET_NAMES`] together.
///
/// A caller that compiles zones one at a time adds each one as it goes. A set past the budget then
/// stops at the zone that passes it, rather than after every zone is in memory. [`Zones::new`]
/// adds every zone again, so a set whose caller skipped this is still refused.
#[derive(Debug, Default, Clone, Copy)]
pub struct Budget {
    pub(crate) records: usize,
    pub(crate) names: usize,
    /// The records of the copy of a local root among `records`, which a refusal names.
    root: usize,
    /// Those of the signed versions that can have to serve, among `records`.
    pending: usize,
}

impl Budget {
    /// Spend what `zone` holds, or refuse the set where that passes the budget. Each target of an
    /// ANAME counts as a record, as each ANAME line counts toward [`crate::MAX_RECORDS`] in the reader.
    pub fn add(&mut self, zone: &Zone) -> Result<(), ZoneError> {
        debug_assert!(zone.is_counted());
        // The records turned off count too: they are read and held.
        let records = zone.served_count() + zone.counts.targets + zone.off.len();
        self.spend(records, zone.names())
    }

    /// The counts alone, so a test holds the boundary without reading a million records.
    pub(crate) fn spend(&mut self, records: usize, names: usize) -> Result<(), ZoneError> {
        self.records = self.records.saturating_add(records);
        self.names = self.names.saturating_add(names);
        if self.records > crate::MAX_SET_RECORDS {
            return Err(self.past_records());
        }
        if self.names > crate::MAX_SET_NAMES {
            return Err(ZoneError::TooManySetNames {
                names: self.names,
                limit: crate::MAX_SET_NAMES,
            });
        }
        Ok(())
    }

    /// A budget with the records that `reserve` leaves free spent already.
    pub(crate) fn reserved(reserve: &RecordReserve) -> Self {
        Self::with(reserve.get(), reserve.pending())
    }

    /// A budget with `root`, the records of the copy of a local root, and `pending`, those of the
    /// signed versions that can have to serve, spent already.
    pub(crate) fn with(root: usize, pending: usize) -> Self {
        Self {
            records: root.saturating_add(pending),
            names: 0,
            root,
            pending,
        }
    }

    /// The refusal of a budget past the bound of the records: with the records of the copy of
    /// the local root named, where it holds some.
    pub(crate) fn past_records(&self) -> ZoneError {
        if self.pending > 0 {
            return ZoneError::TooManySetRecordsWithPending {
                records: self.records,
                pending: self.pending,
                limit: crate::MAX_SET_RECORDS,
            };
        }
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
        let mut budget = Budget::with(records, self.reserve.pending());
        Self::spend(&mut budget, &self.zones)
    }

    /// Whether this set fits its budget where the zone `id` of an operator serves `records` records,
    /// such as those of a version that is not signed yet.
    ///
    /// # Errors
    ///
    /// Those of [`Zones::room_for`].
    pub fn room_for_version(&self, id: &ZoneId, records: usize) -> Result<(), ZoneError> {
        let mut budget = Budget::reserved(&self.reserve);
        let zones = self.zones.iter();
        for zone in zones.filter(|zone| zone.origin == Origin::Operator) {
            budget.add(zone)?;
            if zone.id == *id {
                budget.spend(records.saturating_sub(zone.served_count()), 0)?;
            }
        }
        Ok(())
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
