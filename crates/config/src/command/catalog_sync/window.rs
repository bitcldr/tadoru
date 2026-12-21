//! The syncs of the secondary catalog zones that the ledger holds, which the refresh task counts
//! against the bounds of a day of its catalogs: the new names of every catalog zone, and the
//! revisions of each.
//!
//! A sync counts where its revision runs for certain, and where it can run:
//!
//! - an activated row, at its `finished_at`, which the applier stamps after the publish, by the
//!   clock of the task, which never runs behind the moment that the clock gate trusted
//! - a staged row, whose time says nothing of when its revision ran: the reader gives it no time,
//!   so the task counts it from now
//! - a row that the recovery of a start wrote off as overtaken ([`OVERTAKEN`]). Such a row reached
//!   the pointer or not, and a later revision replaced it, so its revision can have run
//!
//! The recovery of a start runs before the task trusts the wall clock, so the time of a row that it
//! finished says nothing: an activated row of the recovery takes [`RECOVERED`], and both kinds have
//! no time, as a staged row. Once the task counted them from a moment of a clock that it trusts, it
//! stamps them with that moment ([`ZonesHandle::settle_catalog_syncs`]), and from then on each
//! counts at its `finished_at`. An overtaken row takes [`OVERTAKEN_SETTLED`] then.
//!
//! A row whose record does not read counts as [`zone::catalog::NEW_APEXES`] new names, so a bound
//! of the day holds whatever the record says.

use tadoru_core::{ChangeOrigin, CommandState, Revision, UnixSeconds};
use zone::ZoneId;

use super::super::{CommandError, ConfigManager, ZonesHandle};

/// The problem that the recovery of a start writes on a staged row that a later revision
/// overtook. A reader of the syncs of the catalog zones reads it back, so the two say it once.
pub(in crate::command) const OVERTAKEN: &str =
    "a later revision is running, so this one was overtaken";

/// The problem of a row of a sync that the recovery of a start activated, by a clock that the
/// refresh task did not trust yet.
pub(in crate::command) const RECOVERED: &str =
    "the recovery of a start finished this sync, by a clock that was not trusted yet";

/// The problem of an overtaken row of a sync, once the refresh task stamped its time by a clock
/// that it trusts.
pub(in crate::command) const OVERTAKEN_SETTLED: &str =
    "a later revision is running, so this one was overtaken. Its time is of a trusted clock";

/// The marks of the rows of the recovery, as [`state::CatalogMarks`] takes them.
const MARKS: state::CatalogMarks<'static> = state::CatalogMarks {
    recovered: RECOVERED,
    overtaken: OVERTAKEN,
    settled: OVERTAKEN_SETTLED,
};

/// The problem that the recovery of a start writes on a row of `origin` that it activates: the
/// mark [`RECOVERED`] for a sync of a catalog zone, and none for any other row.
pub(in crate::command) fn recovered(origin: &ChangeOrigin) -> Option<&'static str> {
    matches!(origin, ChangeOrigin::Catalog { .. }).then_some(RECOVERED)
}

/// Whether the revision of a sync runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// The row is activated.
    Certainly,
    /// The row is staged, or the recovery wrote it off as overtaken.
    Possibly,
    /// The row failed before its revision could run, or holds no revision of a sync.
    Not,
}

/// One sync of a secondary catalog zone, as the ledger holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSeen {
    pub catalog: ZoneId,
    pub revision: tadoru_core::Revision,
    pub ran: Ran,
    /// When the revision ran at the latest, in seconds since 1970, or `None` where it can run now
    /// or where its time says nothing: a staged row, a row of the recovery that no stamp settled,
    /// or a row of [`Ran::Not`].
    pub at: Option<tadoru_core::UnixSeconds>,
    /// The names that the sync added and that had no row of the serial witness.
    pub new_names: u32,
}

/// What a read of the syncs found, and the highest revision of the ledger before it read, so a
/// later read above that revision takes each row that this one did not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncRows {
    pub newest: Option<tadoru_core::Revision>,
    pub rows: Vec<SyncSeen>,
}

#[cfg(test)]
thread_local! {
    /// The rows of one page of a read, where a test sets it.
    pub(super) static PAGE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The rows of one page of a read.
fn page() -> usize {
    #[cfg(test)]
    if let Some(page) = PAGE.with(std::cell::Cell::get) {
        return page;
    }
    state::MAX_AUDIT_ROWS
}

impl ZonesHandle<'_> {
    /// Each sync of a secondary catalog zone whose revision can run since `since`, in seconds since
    /// 1970, as the module documentation says. It reads every page, in the order of the revisions,
    /// and stops at no row by its time. It takes no lock of the applier.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn catalog_syncs(self, since: tadoru_core::UnixSeconds) -> Result<SyncRows, CommandError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        super::hooks::unread(self.manager)?;
        let control = &self.manager.control;
        let newest = control.newest_revision()?.map(Revision::value);
        let mut rows = Vec::new();
        let mut before = None;
        loop {
            let read = control.catalog_rows(since, MARKS, before, page())?;
            let full = read.len() >= page();
            before = read.last().and_then(|row| row.revision);
            rows.extend(read.into_iter().filter_map(seen));
            if !full || before.is_none() {
                break;
            }
        }
        Ok(SyncRows {
            newest: newest.map(Revision::new),
            rows,
        })
    }

    /// Each row of a sync of a secondary catalog zone above `after`, in any state and at any time,
    /// in the order of the revisions. It takes no lock of the applier.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn catalog_syncs_after(
        self,
        after: tadoru_core::Revision,
    ) -> Result<SyncRows, CommandError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        super::hooks::unread(self.manager)?;
        let control = &self.manager.control;
        let newest = control.newest_revision()?.map(Revision::value);
        let mut rows = Vec::new();
        let mut from = after;
        loop {
            let read = control.catalog_rows_after(from, page())?;
            let full = read.len() >= page();
            match read.last().and_then(|row| row.revision) {
                Some(last) => from = last,
                None => break,
            }
            rows.extend(read.into_iter().filter_map(seen));
            if !full {
                break;
            }
        }
        Ok(SyncRows {
            newest: newest.map(Revision::new),
            rows,
        })
    }

    /// Stamp each row of a sync that the recovery of a start finished, and that no stamp settled
    /// yet, with `at`, in seconds since 1970: a moment of a clock that the task trusts, at or after
    /// the moment that it began to count those rows a full day. Gives the rows stamped.
    ///
    /// # Errors
    ///
    /// A write of the ledger that fails.
    pub fn settle_catalog_syncs(self, at: tadoru_core::UnixSeconds) -> Result<usize, CommandError> {
        let stamped = self.manager.control.settle_catalog_rows(at, MARKS)?;
        Ok(stamped)
    }
}

/// What `row` says of its sync, or `None` where it is no row of a catalog zone with a revision.
fn seen(row: state::Recorded) -> Option<SyncSeen> {
    let revision = row.revision?.value();
    let ChangeOrigin::Catalog { zone } = &row.origin else {
        return None;
    };
    let catalog = ZoneId::new(zone).ok()?;
    let finished = row.finished_at.map(UnixSeconds::value);
    let (ran, at) = match (row.state, row.problem.as_deref()) {
        (CommandState::Activated, Some(RECOVERED)) => (Ran::Certainly, None),
        (CommandState::Activated, _) => (Ran::Certainly, finished),
        (CommandState::Staged, _) => (Ran::Possibly, None),
        (CommandState::Failed, Some(OVERTAKEN)) => (Ran::Possibly, None),
        (CommandState::Failed, Some(OVERTAKEN_SETTLED)) => (Ran::Possibly, finished),
        _ => (Ran::Not, None),
    };
    let new_names = match ran {
        Ran::Not => 0,
        Ran::Certainly | Ran::Possibly => new_names_of(revision, row),
    };
    Some(SyncSeen {
        catalog,
        revision: Revision::new(revision),
        ran,
        at: at.map(UnixSeconds::new),
        new_names,
    })
}

/// The new names that the record of `row`, the row of `revision`, says that its sync added. A
/// record that does not read, or that names no sync, gives the whole bound.
fn new_names_of(revision: u64, row: state::Recorded) -> u32 {
    let whole = u32::try_from(zone::catalog::NEW_APEXES).unwrap_or(u32::MAX);
    match ConfigManager::record_in(Revision::new(revision), row) {
        Ok(Some((generation, _))) => generation
            .catalogs
            .sync
            .map_or(whole, |sync| sync.new_names),
        Ok(None) | Err(_) => whole,
    }
}
