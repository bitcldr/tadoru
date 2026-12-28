//! How many records a zone holds, kept from the moment that it is built.
//!
//! The budget of a set asks each zone of the set at each change of one of them. No setter of a zone
//! changes its records, so one walk at its build is enough.

use crate::Zone;
use crate::sign::Holding;

/// The counts of the source of a zone. The signed form keeps its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    records: usize,
    /// The heap of the parts of the records with a list of them ([`Holding::parts`]).
    parts: usize,
    /// The targets of the ANAME records.
    pub(crate) targets: usize,
    /// Those of `records` that no walk finds, because a test stated them.
    stated: hooks::Stated,
}

impl Counts {
    /// The counts of `zone` by a walk.
    pub(crate) fn of(zone: &Zone) -> Self {
        Self {
            records: zone.holds().count(),
            parts: zone.holds().fold(0, |sum, record| {
                sum.saturating_add(record.rdata.parts_bound())
            }),
            targets: zone.anames.values().map(|owner| owner.targets.len()).sum(),
            stated: hooks::Stated::default(),
        }
    }
}

/// The records that a test states of a zone, so it brings a set to its bound with no million of
/// lines to read.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks {
    use super::{Counts, Zone};

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct Stated(usize);

    impl Counts {
        /// These counts with the records that a walk finds alone.
        pub(super) fn found(self) -> Self {
            Self {
                records: self.records - self.stated.0,
                stated: Stated::default(),
                ..self
            }
        }
    }

    impl Zone {
        /// This zone with `records` more in its count, which it does not hold.
        pub(crate) fn state_records(mut self, records: usize) -> Self {
            self.counts.records += records;
            self.counts.stated.0 += records;
            self
        }
    }
}
/// The hook in a build with no tests: it holds nothing and changes nothing.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::Counts;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct Stated(());

    impl Counts {
        #[inline(always)]
        pub(super) fn found(self) -> Self {
            self
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many walks over each record of a zone this thread began: a digest, a difference and the
    /// octets of a whole answer.
    pub(crate) static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count one walk over the records of a zone, in a test.
pub(crate) fn walked() {
    #[cfg(test)]
    WALKS.with(|walks| walks.set(walks.get() + 1));
}

impl Zone {
    /// Whether the kept counts are those of a walk, but for the records that a test stated.
    pub(crate) fn is_counted(&self) -> bool {
        let found = self.counts.found();
        found == Counts::of(self)
            && found.records + self.signed_records() == self.served_records().count()
    }

    /// How many records the zone holds, without those that a signer made.
    pub fn records(&self) -> usize {
        self.counts.records
    }

    /// How many records the source of the zone spends of [`crate::MAX_SET_RECORDS`]. Each target of
    /// an ANAME counts as one, and so does each record turned off: they are read and held.
    pub(crate) fn own_records(&self) -> usize {
        self.counts.records + self.counts.targets + self.off.len()
    }

    /// How many records the signed form adds, or none.
    pub(crate) fn signed_records(&self) -> usize {
        self.signed.as_deref().map_or(0, |signed| signed.count)
    }

    /// How many records the zone serves: those of [`Zone::served_records`].
    pub fn served_count(&self) -> usize {
        self.records() + self.signed_records()
    }

    /// What this version holds. A record that a signer makes has no list of parts.
    pub fn holding(&self) -> Holding {
        Holding {
            records: self.served_count(),
            parts: self.counts.parts,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
