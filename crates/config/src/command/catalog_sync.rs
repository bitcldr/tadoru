//! The sync of a secondary catalog zone: the members that its copy lists, made, changed and
//! removed in one revision under the lock of the applier.
//!
//! [`ZonesHandle::catalog_plan`] reads the plan of one catalog zone and writes nothing.
//! [`ZonesHandle::submit_catalog_sync`] plans again under the lock, and where the plan applies and
//! changes something, it lowers [`Payload::CatalogSync`] into a batch of the files of the members.
//! That batch goes through every check of a revision. A sync that ends before the files (the
//! catalog is gone, off, stopped, unloaded, expired or broken, the plan is empty, waits or is past
//! a bound) writes no row and no revision.
//!
//! The sync owns five keys of the `zone.toml` of a member: `name`, `kind`, `member_of`,
//! `member_label` and `member_groups`. It edits a file that runs through `toml_edit`, so the keys
//! and the comments of the operator stay.
//!
//! **The fresh members.** Each member that a plan adds is fresh, a reset at the id of a member that
//! the plan replaces included. A fresh member takes no copy: the set of the revision holds it
//! unloaded, so its first transfer is a whole one. Before the row of the revision says `staged`,
//! the files of any copy at its id go, so no start can serve an old copy as the copy of the new
//! member, whose row of the witness stays with the apex. A start finishes a staged row by
//! activating it. Where the row is a sync, by its summary, the start deletes again before the flip
//! the copy of each member that the staged set makes fresh against its parent, since the revision
//! before can run on and install one again. A staged row of any other command keeps its copies. So
//! every way to the new revision passes a deletion. Where the old revision stays in force after the
//! deletion (a crash between the deletion and the mark, a deletion that fails part way, a failure
//! of the mark, of the rows of the witness or of the flip, and a start that writes the staged row
//! off), a member that the plan reset and whose copy stays absent needs a whole transfer after a
//! restart. A try of such a member that runs can lose its staged file in the same way, and the next try transfers
//! the zone again.
//! Right after the flip, before the publish, the book drops the held copy of each fresh member and
//! gives it the generation of the new revision, so the refresh task follows it as a new zone.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Authority, Touched};

use dns_proto::{Name, Serial};
use tadoru_core::{Acting, Again, ChangeOrigin, Revision};
use zone::ZoneId;
use zone::catalog::{
    Broken, Budget, Catalog, CatalogPlan, Held, InForce, Inputs, Label, LastSync, MemberChange,
    NewMember, Other, Over, PlanDigest, Planned, Role,
};

use super::copies::{STOP_EXPIRED, served_zone};
use super::ids::{SyncParts, catalog_sync_id};
use super::{
    Applied, Command, CommandError, ConfigManager, Locked, Payload, RecordTag, ZonesHandle,
};
use crate::command::applying::Purpose;
use crate::generation::Catalogs;
use settings::error::ConfigError;
use settings::live::Snapshot;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
/// A build without the hooks of the sync has their fallbacks, which give what the sync does
/// alone: no step before the lock, the rows of a page of the store, and no refusal, failed read,
/// failed deletion or failed mark of a test.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use super::super::{CommandError, ConfigManager};

    #[inline(always)]
    pub(super) fn before_sync_lock(_: &ConfigManager) {}

    #[inline(always)]
    pub(super) fn page(rows: usize) -> usize {
        rows
    }

    #[inline(always)]
    pub(super) fn refused(_: &ConfigManager) -> Result<(), CommandError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn unread(_: &ConfigManager) -> Result<(), CommandError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn removal_fails(_: &zone::ZoneId) -> Option<&'static str> {
        None
    }

    #[inline(always)]
    pub(super) fn after_removal() -> Result<(), CommandError> {
        Ok(())
    }
}
mod record;
mod window;

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub use hooks::fail_next_activation_for_tests;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use hooks::{
    fail_catalog_reads_for_tests, refuse_catalog_syncs_for_tests, seed_witness_rows_for_tests,
};
pub(in crate::command) use window::{OVERTAKEN, recovered};
pub use window::{Ran, SyncRows, SyncSeen};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod coo;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fixture;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod channel_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod channel_restart_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod signed_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod records;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod clock_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod open_change_tests;

// The tests read hooks of `state` that a build with debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod window_tests;

/// The wall clock of a sync, in seconds since 1970, which the applier reads under its lock and
/// again after the publish of the revision ([`ZonesHandle::submit_catalog_sync_with_clock`]).
pub type SyncClock = Arc<dyn Fn() -> UnixSeconds + Send + Sync>;

/// Why a secondary catalog zone gives no plan. Its members stay as they are, and serve on their
/// own timers (RFC 9432 section 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unplanned {
    /// The revision in force holds no secondary catalog zone at the id.
    Gone,
    /// The `zone.toml` of the catalog zone turns it off.
    Off,
    /// The catalog zone is stopped, for this reason, which names the way out. A stop of an
    /// expired copy is [`Unplanned::Expired`], and a zone with no copy yet is
    /// [`Unplanned::Unloaded`].
    Stopped(Arc<str>),
    /// The catalog zone holds no copy yet.
    Unloaded,
    /// The copy of the catalog zone came unsigned or under another key than its `primary_key` in
    /// force, so no member changes until a whole transfer signed by that key loads.
    Unproven,
    /// The catalog zone asks its own primaries over TLS or QUIC, and no whole transfer over that
    /// channel, under its pins and its entries in force, proved its copy in this run of the
    /// server. So no member changes until one loads. A start proves no copy.
    Unencrypted,
    /// The copy of the catalog zone is past its deadline.
    Expired,
    /// The copy does not read as a catalog zone.
    Broken(Broken),
}

/// What [`ZonesHandle::catalog_plan`] read of one secondary catalog zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanRead {
    Unplanned(Unplanned),
    /// The plan, against the copy at `serial`. The plan is boxed, as it is far larger than a
    /// reason.
    Planned {
        serial: Serial,
        plan: Box<CatalogPlan>,
    },
}

/// An ask of the operator to release the plan of `catalog` that waits, for `digest` alone.
pub struct CatalogRelease {
    pub catalog: ZoneId,
    pub digest: PlanDigest,
    /// On whose word the members change.
    pub authority: Authority,
    /// Who asked for the release, for the audit.
    pub acting: Acting,
    /// Takes what the release did. The refresh task calls it once on every path.
    pub reply: Box<dyn FnOnce(CatalogReleased) + Send>,
}

impl fmt::Debug for CatalogRelease {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("CatalogRelease")
            .field("catalog", &self.catalog)
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

/// What a release did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogReleased {
    /// The plan applied as a revision.
    Synced(LastSync),
    /// No plan of the catalog zone waits.
    NotHeld,
    /// The plan that waits has another digest now: this one, or none.
    Moved(Option<Held>),
    /// The zone is no secondary catalog zone that the task knows.
    NotCatalog,
    /// A bound of the day holds the catalog zone until `frees_at`. Where `frees_at` is `None`, the
    /// pace is not known yet: the clock gate does not trust the wall clock since the start, or the
    /// ledger did not read since a result that was not certain, so no moment can be named.
    Paced { frees_at: Option<SystemTime> },
    /// Too many releases wait already.
    Busy,
    /// The word of the release does not allow this part of the plan. Nothing changed.
    NotAllowed(Touched),
    /// The release waited too long for its turn ([`crate::RIGHTS_LAST`]). Nothing changed.
    TooLate,
    /// The release did not run, for this reason.
    Failed(String),
    /// The release ran, and its outcome is not known: the revision can run or not.
    Unknown,
}

/// One try of the sync of a secondary catalog zone, as its caller asks for it. The step makes the
/// command under the lock of the applier, with an id from the plan that it reads
/// ([`ZonesHandle::submit_catalog_sync`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTry {
    /// The secondary catalog zone.
    pub catalog: ZoneId,
    /// The plan that waits, which the try releases, and who released it. `None` for a sync that the
    /// server makes for itself.
    pub release: Option<SyncRelease>,
    /// The number of the try, from 1. A try that a check refused is spent: the ledger answers it
    /// again with [`CommandError::AlreadyFailed`], and the caller takes the next number. A retry
    /// after a crash between the submit and its answer keeps its number.
    pub attempt: u32,
}

/// The release of a held plan by a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRelease {
    pub digest: PlanDigest,
    /// On whose word the members change. The applier asks it for each of them.
    pub authority: Authority,
    /// Who asked for the release, for the audit.
    pub acting: Acting,
}

/// What [`ZonesHandle::submit_catalog_sync`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Synced {
    /// The plan applied as a revision.
    Applied { applied: Applied, planned: Planned },
    /// The sync ended before the files, and wrote nothing.
    Ended(SyncEnded),
}

/// Why a sync wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEnded {
    Unplanned(Unplanned),
    /// The plan adds, removes and changes nothing. It can still refuse names.
    Empty(Planned),
    /// The plan waits for a release of its digest.
    Held(Planned, Held),
    /// The plan passes a bound, so the catalog is not processed.
    Over(Over),
    /// A release named the digest `named`, and the plan is now `plan`.
    CatalogMoved {
        named: PlanDigest,
        plan: PlanDigest,
    },
}

/// The sync that [`ZonesHandle::submit_catalog_sync`] lowered under the lock, which the stage of
/// its revision takes: the batch of the files of the members, and each fresh member with its apex.
pub(in crate::command) struct Prepared {
    catalog: ZoneId,
    batch: Payload,
    fresh: Vec<(ZoneId, Name<'static>)>,
    /// What the record of the revision keeps of the sync.
    facts: record::SyncFacts,
    /// The wall clock of the sync, which stamps the row once the revision is published.
    clock: SyncClock,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Prepared")
            .field("catalog", &self.catalog)
            .field("batch", &self.batch)
            .field("fresh", &self.fresh)
            .field("facts", &self.facts)
            .finish_non_exhaustive()
    }
}

/// The read of the plan of one secondary catalog zone under the lock: the serial of its copy, what
/// the id of a sync takes from the read, and the plan.
struct PlanBasis {
    serial: Serial,
    /// The digest of the content of the copy that the plan read.
    copy: [u8; 32],
    /// The tag of the revision in force, or `None` where its record does not read.
    base: Option<RecordTag>,
    plan: CatalogPlan,
}

/// Clears the prepared sync on every way out of the sync, a panic included.
struct ClearPrepared<'a> {
    manager: &'a ConfigManager,
}

impl Drop for ClearPrepared<'_> {
    fn drop(&mut self) {
        *self.manager.prepared_sync() = None;
    }
}

// The step before the lock of a sync that the tests of this crate name here.
#[cfg(test)]
pub(in crate::command) use hooks::BEFORE_SYNC_LOCK;

impl ZonesHandle<'_> {
    /// The plan of the secondary catalog zone `id` against the revision in force, at `now`, read
    /// under the lock of the applier. It writes nothing.
    ///
    /// `added_in_window` is the count of new names that the syncs of every secondary catalog zone
    /// added in the last 24 hours. The applier takes it as given and cannot correct a stale count,
    /// so the caller runs one sync at a time and adds the new names of each applied sync before it
    /// plans again.
    ///
    /// # Errors
    ///
    /// [`CommandError::Stopping`] where the applier is closed, and a `zone.toml` of the revision
    /// that does not read. [`CommandError::ZoneState`] ("revision N runs and revision M serves")
    /// where the revision in force is not the one that the live pointer serves, as after a commit
    /// hook that failed: no plan is read until a revision is published.
    pub fn catalog_plan(
        self,
        id: &ZoneId,
        added_in_window: usize,
        now: UnixSeconds,
    ) -> Result<PlanRead, CommandError> {
        let applying = self.manager.hold_for(Purpose::Read)?;
        Ok(
            match applying
                .locked()
                .plan_catalog(id, added_in_window, now.value())?
            {
                Err(unplanned) => PlanRead::Unplanned(unplanned),
                Ok(basis) => PlanRead::Planned {
                    serial: basis.serial,
                    plan: Box::new(basis.plan),
                },
            },
        )
    }

    /// Sync the members of the secondary catalog zone that `sync` names, at `now`, in the order of
    /// the module documentation. The plan, the command, the files and the revision are one step
    /// under the lock of the applier. The command is a [`Payload::CatalogSync`] of origin
    /// [`ChangeOrigin::Catalog`], with an id from the copy, the revision in force, the plan, the
    /// release and the try ([`SyncTry`]). A repeat of a spent id answers as the ledger answers a
    /// repeat: the answer of an applied row, and [`CommandError::AlreadyFailed`] for a refused one.
    ///
    /// `added_in_window` holds to the contract of [`ZonesHandle::catalog_plan`]: one sync at a
    /// time, and the new names of each applied sync counted before the next plan.
    ///
    /// # Errors
    ///
    /// A closed applier, a file or a record of the revision that does not read, and each refusal
    /// of the revision, which its row keeps as `failed`. [`CommandError::ZoneState`]
    /// comes in two cases. Before any row, with "revision N runs and revision M serves", where the
    /// revision in force is not the one that the live pointer serves: the sync waits until a
    /// revision is published. After the row, with a `failed` row that spends the id, where the
    /// copy of a fresh member does not delete: its words name the directory of the member, which
    /// the operator makes writable. [`CommandError::NotSettled`] where a change of signed zones is
    /// not at its end and the ledger holds no answer for this try: nothing is recorded, so the same
    /// try can run later.
    pub fn submit_catalog_sync(
        self,
        sync: SyncTry,
        added_in_window: usize,
        now: UnixSeconds,
    ) -> Result<Synced, CommandError> {
        self.submit_catalog_sync_with_clock(sync, added_in_window, Arc::new(move || now))
    }

    /// [`ZonesHandle::submit_catalog_sync`], with the wall clock read from `clock` once the lock of
    /// the applier is held, and again once the revision is published. So the deadline of the copy
    /// is judged at the moment that the sync plans, however long it waited for the lock, and the
    /// row says `finished_at` no earlier than the publish: a reader of the ledger never takes the
    /// revision for older than it is.
    ///
    /// # Errors
    ///
    /// As [`ZonesHandle::submit_catalog_sync`].
    pub fn submit_catalog_sync_with_clock(
        self,
        sync: SyncTry,
        added_in_window: usize,
        clock: SyncClock,
    ) -> Result<Synced, CommandError> {
        let manager = self.manager;
        let SyncTry {
            catalog,
            release,
            attempt,
        } = sync;
        let (release, authority, acting) = match release {
            Some(SyncRelease {
                digest,
                authority,
                acting,
            }) => (Some(digest), authority, acting),
            None => (None, Authority::Server, Acting::server()),
        };
        hooks::before_sync_lock(manager);
        let applying = manager.hold_applying_by(Purpose::Command, &authority, None)?;
        crate::command::touched::ask_sync(&authority)?;
        let mut tried = applying.tried();
        let now = clock();
        let locked = tried.locked();
        // While a change of signed zones is not at its end, no plan of now counts: the pointer can
        // be ahead of what serves, and can still go back. A repeat gets the answer of the ledger.
        if let Err(shut) = locked.nothing_open() {
            let sync = SyncTry {
                catalog,
                release: release.map(|digest| SyncRelease {
                    digest,
                    authority: authority.clone(),
                    acting: acting.clone(),
                }),
                attempt,
            };
            if let Some(id) = locked.id_on_served(&sync, added_in_window, now.value()) {
                tried.clear(&id, Again::Never, |row| {
                    manager.ask_stored(&authority, row, false)
                })?;
            }
            return Err(shut.into());
        }
        let PlanBasis {
            serial,
            copy,
            base,
            plan,
        } = match locked.plan_catalog(&catalog, added_in_window, now.value())? {
            Err(unplanned) => return Ok(Synced::Ended(SyncEnded::Unplanned(unplanned))),
            Ok(basis) => basis,
        };
        let planned = match planned_for(plan, release) {
            Ok(planned) => planned,
            Err(ended) => return Ok(Synced::Ended(*ended)),
        };
        if planned.is_empty() {
            return Ok(Synced::Ended(SyncEnded::Empty(planned)));
        }
        // The plan read a revision in force, so one runs.
        let Some(revision) = manager
            .generations
            .current()
            .map_err(CommandError::Invalid)?
        else {
            return Ok(Synced::Ended(SyncEnded::Unplanned(Unplanned::Gone)));
        };
        let id = catalog_sync_id(&SyncParts {
            catalog: &catalog,
            serial,
            copy,
            base,
            plan: *planned.digest().as_bytes(),
            release: release.map(|release| *release.as_bytes()),
            attempt,
        });
        let command = Command {
            id,
            origin: ChangeOrigin::Catalog {
                zone: catalog.as_str().to_string(),
            },
            authority,
            acting,
            revision: None,
            payload: Payload::CatalogSync {
                catalog: catalog.clone(),
                release,
            },
        };
        let (batch, fresh) = locked.member_files(revision, &catalog, &planned)?;
        *manager.prepared_sync() = Some(Prepared {
            catalog,
            batch,
            fresh,
            facts: record::SyncFacts::of(&planned, serial),
            clock,
        });
        let clear = ClearPrepared { manager };
        let applied = manager.apply_locked(tried.generation()?, command, Again::Never, now.value());
        drop(clear);
        Ok(Synced::Applied {
            applied: applied?,
            planned,
        })
    }
}

/// The plan that a sync applies: `plan`, where nothing holds it, or where `release` names it. The
/// error is how the sync ends with no command.
fn planned_for(plan: CatalogPlan, release: Option<PlanDigest>) -> Result<Planned, Box<SyncEnded>> {
    let moved = |named: PlanDigest, plan: PlanDigest| SyncEnded::CatalogMoved { named, plan };
    let ended = match (plan, release) {
        (CatalogPlan::Over(over), _) => SyncEnded::Over(over),
        (CatalogPlan::Held(planned, held), None) => SyncEnded::Held(planned, held),
        (CatalogPlan::Held(planned, held), Some(named)) if *held.digest() == named => {
            return Ok(planned);
        }
        (CatalogPlan::Held(_, held), Some(named)) => moved(named, *held.digest()),
        (CatalogPlan::Ready(planned), Some(named)) if *planned.digest() != named => {
            moved(named, *planned.digest())
        }
        (CatalogPlan::Ready(planned), _) => return Ok(planned),
    };
    Err(Box::new(ended))
}

impl ConfigManager {
    /// The `finished_at` of the row of a command that the applier finishes at `now`: for a sync, the
    /// clock of the sync read after the publish, and never before `now`.
    pub(in crate::command) fn finished_at(&self, now: i64) -> i64 {
        self.prepared_sync().as_ref().map_or(now, |prepared| {
            ((prepared.clock)().max(UnixSeconds::new(now))).value()
        })
    }

    /// The cell of the sync that the applier prepared under its lock.
    fn prepared_sync(&self) -> std::sync::MutexGuard<'_, Option<Prepared>> {
        self.catalog_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refuse a sync that no step under the lock prepared, before a row is spent on it: one sent
    /// to [`ConfigManager::submit`] or any entry but [`ZonesHandle::submit_catalog_sync`], and a
    /// sync inside a batch or a thaw at any depth, which no step prepares.
    pub(in crate::command) fn refuse_unprepared_sync(
        &self,
        payload: &Payload,
    ) -> Result<(), CommandError> {
        let catalog = match payload {
            Payload::CatalogSync { catalog, .. } => {
                let prepared = self
                    .prepared_sync()
                    .as_ref()
                    .is_some_and(|prepared| prepared.catalog == *catalog);
                if prepared {
                    return Ok(());
                }
                catalog
            }
            other => match sync_in(other) {
                Some(catalog) => catalog,
                None => return Ok(()),
            },
        };
        Err(self.sync_refusal(catalog))
    }

    /// Refuse a payload that holds a sync at any depth, itself included, for an entry that writes a
    /// row of the ledger and is no step of a sync, such as [`ConfigManager::refuse_on`].
    pub(in crate::command) fn refuse_any_sync(
        &self,
        payload: &Payload,
    ) -> Result<(), CommandError> {
        match sync_in(payload) {
            Some(catalog) => Err(self.sync_refusal(catalog)),
            None => Ok(()),
        }
    }

    /// The refusal of a sync of the secondary catalog zone `catalog` that came by another entry.
    fn sync_refusal(&self, catalog: &ZoneId) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path,
            "payload",
            format!(
                "the sync of the secondary catalog zone {catalog} is built by the applier, and goes \
                 through submit_catalog_sync"
            ),
        ))
    }

    /// `command`, a sync, as the batch of the files that its step prepared, with the same id and
    /// origin, so every check of a revision reads its files.
    pub(in crate::command) fn lowered_sync(
        &self,
        command: &Command,
    ) -> Result<Command, CommandError> {
        let batch = match &command.payload {
            Payload::CatalogSync { catalog, .. } => self
                .prepared_sync()
                .as_ref()
                .filter(|prepared| prepared.catalog == *catalog)
                .map(|prepared| prepared.batch.clone()),
            _ => None,
        };
        match batch {
            Some(payload) => Ok(Command {
                payload,
                ..command.clone()
            }),
            None => {
                self.refuse_unprepared_sync(&command.payload)?;
                Err(CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path,
                    "payload",
                    "is not the sync of a secondary catalog zone",
                )))
            }
        }
    }

    /// Whether the sync that runs makes zone `id` fresh, so the set of its revision takes no copy
    /// for it.
    pub(in crate::command) fn fresh_in_sync(&self, id: &ZoneId) -> bool {
        self.prepared_sync()
            .as_ref()
            .is_some_and(|prepared| prepared.fresh.iter().any(|(fresh, _)| fresh == id))
    }

    /// Each fresh member of the sync that runs, with its apex.
    fn fresh_of_sync(&self) -> Vec<(ZoneId, Name<'static>)> {
        self.prepared_sync()
            .as_ref()
            .map(|prepared| prepared.fresh.clone())
            .unwrap_or_default()
    }
}

impl Locked<'_> {
    /// Before the row of a sync says `staged`: delete the copy, `secondary.checked` and the
    /// temporaries at the id of each fresh member, as the module documentation says. A deletion
    /// that fails refuses the sync, which names the directory of the member.
    pub(in crate::command) fn fresh_copies_removed(&self) -> Result<(), CommandError> {
        hooks::refused(self)?;
        for (id, _) in self.fresh_of_sync() {
            if let Some(words) = hooks::removal_fails(&id) {
                return Err(fresh_refusal(self, &id, words));
            }
            if let Err(error) = self.remove_left_copy(&id) {
                return Err(fresh_refusal(self, &id, &error.to_string()));
            }
        }
        hooks::after_removal()?;
        Ok(())
    }

    /// Before a start activates the staged revision of a sync, whose set is `files`: delete the
    /// copy of each member that the set makes fresh against the set of its parent revision
    /// `parent`. The row names no plan, so the two sets tell. A member is fresh where the parent
    /// holds no member at its id with its name, its catalog and its label, so each reset and each
    /// add counts. A parent that does not read makes every member of the sync fresh. A member that
    /// a `coo` moved or a relabel kept counts too: it loses its copy and takes a whole transfer,
    /// and no old copy serves. A deletion that fails refuses the activation, and the start writes
    /// the row off.
    pub(in crate::command) fn staged_fresh_removed(
        &self,
        parent: Option<u64>,
        files: &crate::generation::FileSet,
        snapshot: &Snapshot,
    ) -> Result<(), CommandError> {
        let standing = |files: &crate::generation::FileSet| {
            settings::zones::catalog_standing_in_set(
                &self.roots.config.path,
                files,
                snapshot.server.forwards(),
                &snapshot.zones,
            )
        };
        let staged = standing(files).map_err(CommandError::Invalid)?;
        let parent = parent
            .and_then(|revision| self.generations.files(Revision::new(revision)).ok())
            .and_then(|files| standing(&files).ok());
        let held: Vec<_> = parent
            .iter()
            .flat_map(|parent| parent.standing().zones().iter().filter_map(member_key))
            .collect();
        for key in staged.standing().zones().iter().filter_map(member_key) {
            if held.contains(&key) {
                continue;
            }
            if let Err(error) = self.remove_left_copy(key.0) {
                return Err(fresh_refusal(self, key.0, &error.to_string()));
            }
        }
        Ok(())
    }

    /// Right after the flip of a sync to `revision`, before the publish: the book drops the held
    /// copy of each fresh member, and gives it the generation of the revision.
    pub(in crate::command) fn fresh_copies_dropped(&self, revision: u64) {
        let fresh = self.fresh_of_sync();
        self.zone_book()
            .retain_copies(|id, _| !fresh.iter().any(|(fresh, _)| fresh == id));
        for (id, apex) in &fresh {
            self.zone_book().renew_generation(id, apex, revision);
        }
    }

    /// The id of the row of `sync`, planned on the revision that the live pointer serves, which is
    /// what a sync before the open change of signed zones planned on. `None` where that plan makes
    /// no command or does not read, so no row can answer for it. It writes nothing.
    fn id_on_served(
        &self,
        sync: &SyncTry,
        added_in_window: usize,
        now: i64,
    ) -> Option<tadoru_core::CommandId> {
        let published = self.live.as_ref()?.snapshot();
        let basis = self
            .plan_on(&published, &sync.catalog, added_in_window, now)
            .ok()?
            .ok()?;
        let planned = planned_for(
            basis.plan,
            sync.release.as_ref().map(|release| release.digest),
        )
        .ok()?;
        (!planned.is_empty()).then(|| {
            catalog_sync_id(&SyncParts {
                catalog: &sync.catalog,
                serial: basis.serial,
                copy: basis.copy,
                base: basis.base,
                plan: *planned.digest().as_bytes(),
                release: sync
                    .release
                    .as_ref()
                    .map(|release| *release.digest.as_bytes()),
                attempt: sync.attempt,
            })
        })
    }

    /// [`ZonesHandle::catalog_plan`] with the lock held.
    fn plan_catalog(
        &self,
        id: &ZoneId,
        added_in_window: usize,
        now: i64,
    ) -> Result<Result<PlanBasis, Unplanned>, CommandError> {
        let gone = Ok(Err(Unplanned::Gone));
        let Some(published) = self.live.as_ref().map(|live| live.snapshot()) else {
            return gone;
        };
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let Some(revision) = current else {
            return gone;
        };
        if published.revision != revision {
            return Err(CommandError::ZoneState(ConfigError::invalid(
                &self.roots.config.path,
                "zones",
                format!(
                    "revision {revision} runs and revision {} serves, so no catalog zone plans \
                     until the revision that runs is served",
                    published.revision
                ),
            )));
        }
        self.plan_on(&published, id, added_in_window, now)
    }

    /// The plan of `id` on the revision that `published` serves.
    fn plan_on(
        &self,
        published: &Snapshot,
        id: &ZoneId,
        added_in_window: usize,
        now: i64,
    ) -> Result<Result<PlanBasis, Unplanned>, CommandError> {
        let gone = Ok(Err(Unplanned::Gone));
        let revision = published.revision;
        let files = self.current_files(Some(revision))?;
        let standing = settings::zones::catalog_standing_in_set(
            &self.roots.config.path,
            &files,
            published.server.forwards(),
            &published.zones,
        )
        .map_err(CommandError::Invalid)?;
        let Some(scope) = standing.scope(id) else {
            return gone;
        };
        let (serial, copy, catalog) = match self.read_catalog(published, id, now) {
            Ok(read) => read,
            Err(unplanned) => return Ok(Err(unplanned)),
        };
        // The record in force: the members that the last sync of each catalog wrote, and the tag
        // of the base. A record that does not decode refuses, and is no hold.
        let (catalogs, base) = match self.recorded_with_bytes(revision)? {
            Some((generation, bytes)) => {
                let base = RecordTag::of(revision, &generation.identity(&bytes));
                (generation.catalogs, Some(base))
            }
            None => (Catalogs::default(), None),
        };
        let reads: Vec<(ZoneId, Option<Catalog>)> = standing
            .scopes()
            .iter()
            .filter(|other| other.id() != id)
            .map(|other| {
                let read = self.read_catalog(published, other.id(), now).ok();
                (other.id().clone(), read.map(|(_, _, catalog)| catalog))
            })
            .collect();
        let others: Vec<Other<'_>> = reads
            .iter()
            .map(|(id, read)| Other::new(id, read.as_ref(), Some(record::last_sync(&catalogs, id))))
            .collect();
        // A stopped zone of the set holds no record, so the DNAME owners of the copy that it holds
        // come from the book.
        let mut in_force = standing.standing().clone();
        let mut ids: Vec<&ZoneId> = published.secondaries.iter().collect();
        ids.sort();
        let stopped: Vec<_> = ids
            .into_iter()
            .filter(|id| served_zone(published, id).is_none_or(|zone| zone.stopped().is_some()))
            .filter_map(|id| self.zone_book().held_copy(id))
            .collect();
        in_force.add_dnames_of(stopped.iter().map(|held| held.copy().zone()));
        // The rows of the witness from the copy that each change of the rows stores, past the
        // bound included, with no lock of the witness.
        let serials = self.witness_serials.load_full();
        let witnessed = |apex: &Name<'_>| {
            serials
                .as_deref()
                .is_none_or(|rows| rows.contains_key(&apex.wire().to_ascii_lowercase()))
        };
        let free_rows = serials.as_deref().map_or(state::MAX_WITNESS_ROWS, |rows| {
            state::MAX_WITNESS_ROWS.saturating_sub(rows.len())
        });
        let plan = CatalogPlan::of(&Inputs {
            scope,
            catalog: &catalog,
            standing: &in_force,
            others: &others,
            budget: Budget::new(&witnessed, added_in_window, free_rows),
            last_sync: Some(record::last_sync(&catalogs, id)),
        });
        Ok(Ok(PlanBasis {
            serial,
            copy,
            base,
            plan,
        }))
    }

    /// The copy of the secondary catalog zone `id` that `published` serves, read as a catalog
    /// zone, with its serial and the digest of its content, or why it gives no plan, in the order
    /// of the module documentation.
    fn read_catalog(
        &self,
        published: &Snapshot,
        id: &ZoneId,
        now: i64,
    ) -> Result<(Serial, [u8; 32], Catalog), Unplanned> {
        let zone = served_zone(published, id)
            .filter(|_| published.secondaries.contains(id))
            .ok_or(Unplanned::Gone)?;
        if !zone.enabled() {
            return Err(Unplanned::Off);
        }
        let stop = zone
            .stopped()
            .map(Arc::<str>::from)
            .or_else(|| self.zone_book().stop_reason(id));
        if let Some(reason) = stop {
            return Err(match &*reason {
                zone::Zone::UNLOADED => Unplanned::Unloaded,
                STOP_EXPIRED => Unplanned::Expired,
                _ => Unplanned::Stopped(reason),
            });
        }
        let held = self
            .zone_book()
            .held_copy(id)
            .filter(|held| {
                held.copy()
                    .zone()
                    .apex()
                    .wire()
                    .eq_ignore_ascii_case(zone.apex().wire())
            })
            .ok_or(Unplanned::Unloaded)?;
        let at = u64::try_from(now)
            .ok()
            .and_then(|seconds| {
                std::time::SystemTime::UNIX_EPOCH
                    .checked_add(std::time::Duration::from_secs(seconds))
            })
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let expired = held.deadline().expired(at);
        // A zone that became a catalog zone can hold a signed copy, and no key, no channel and no
        // size of it matters then.
        if held.copy().zone().is_signed_copy() {
            let apex = zone.apex().clone();
            return Err(match expired {
                true => Unplanned::Expired,
                false => Unplanned::Broken(Broken::Signed { apex }),
            });
        }
        // A copy that the key of this revision did not sign proves nothing of the members, also
        // where an older key signed it. A plan before the key changed, a release of its digest and
        // the read of another catalog of a `coo` all come here, under the lock.
        let key = zone.overrides().notifiers().and_then(zone::Notifiers::key);
        if super::copies::unproven(key, Some(&held)) {
            return Err(Unplanned::Unproven);
        }
        // A catalog over TLS or QUIC plans only from a copy that a whole transfer over its channel
        // in force proved in this run: a copy over TCP, one that the start read, or one of an older
        // channel proves nothing of the members.
        let turn = self.zone_book().channel_turn_of(published, id).0;
        if super::copies::unencrypted(published, id, turn, Some(&held)) {
            return Err(Unplanned::Unencrypted);
        }
        if expired {
            return Err(Unplanned::Expired);
        }
        let copy = held.copy().zone();
        // The bound of a copy holds here, however the copy came: a transfer, the disk at a start,
        // or a zone whose kind turned it into a catalog zone with the copy that it held.
        let records = copy.records();
        if records > zone::catalog::CATALOG_RECORDS {
            let apex = copy.apex().clone();
            return Err(Unplanned::Broken(Broken::Records { apex, records }));
        }
        Catalog::read(copy)
            .map(|catalog| (copy.soa().serial, held.digest().octets(), catalog))
            .map_err(Unplanned::Broken)
    }

    /// The batch of the files of `planned`, the plan of catalog zone `catalog` against `revision`,
    /// and each fresh member with its apex, in the order of the module documentation.
    fn member_files(
        &self,
        revision: Revision,
        catalog: &ZoneId,
        planned: &Planned,
    ) -> Result<(Payload, Vec<(ZoneId, Name<'static>)>), CommandError> {
        let parent = self.recorded_generation(revision)?.ok_or_else(|| {
            CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "zones",
                format!("revision {revision} has no record, so no file of a member is known"),
            ))
        })?;
        let recorded = |id: &ZoneId| -> Vec<PathBuf> {
            let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
            parent
                .manifest
                .iter()
                .map(|entry| entry.path.clone())
                .filter(|path| path.starts_with(&directory))
                .collect()
        };
        let removed: BTreeSet<&ZoneId> = planned.remove().iter().collect();
        let added: BTreeSet<&ZoneId> = planned.add().iter().map(NewMember::id).collect();
        let mut members = Vec::new();
        let mut fresh = Vec::new();
        for add in planned.add() {
            let meta = meta_of(add.id());
            let content = member_text(catalog, add);
            // A reset replaces the member at its id: every file of the member goes, and its
            // `zone.toml` is written new. Any other add makes a directory that no zone holds.
            let replaced = match removed.contains(add.id()) {
                true => recorded(add.id()),
                false => Vec::new(),
            };
            for path in replaced.iter().filter(|path| **path != meta) {
                members.push(Payload::DeleteFile { path: path.clone() });
            }
            members.push(match replaced.contains(&meta) {
                true => Payload::ReplaceFile {
                    path: meta,
                    content,
                },
                false => Payload::CreateFile {
                    path: meta,
                    content,
                },
            });
            fresh.push((add.id().clone(), add.name().clone()));
        }
        for id in planned.remove().iter().filter(|id| !added.contains(id)) {
            for path in recorded(id) {
                members.push(Payload::DeleteFile { path });
            }
        }
        for change in planned.change() {
            let meta = meta_of(change.id());
            let file = self.roots.config.path.join(&meta);
            let unread = |why: &str| {
                CommandError::Invalid(ConfigError::invalid(
                    &file,
                    "zones",
                    format!(
                        "the zone.toml of member {} in the running revision does not read ({why}), \
                         so the sync cannot change it",
                        change.id()
                    ),
                ))
            };
            let bytes = self
                .file_of(revision, &meta)?
                .ok_or_else(|| unread("it is not there"))?;
            let text = String::from_utf8(bytes).map_err(|error| unread(&error.to_string()))?;
            let content = changed_text(&file, &text, change).map_err(CommandError::Invalid)?;
            members.push(Payload::ReplaceFile {
                path: meta,
                content,
            });
        }
        Ok((Payload::Batch(members), fresh))
    }
}

/// Whether `summary`, the summary that a row of the ledger keeps, is the summary of a sync, so the
/// start that finishes its staged revision deletes the copies of its fresh members again.
pub(in crate::command) fn is_sync_summary(summary: &str) -> bool {
    summary.starts_with(super::ids::SYNC_SUMMARY)
}

/// The id, the name, the catalog zone and the label of `zone`, where it is a member of a secondary
/// catalog zone.
fn member_key(zone: &InForce) -> Option<(&ZoneId, &Name<'static>, &ZoneId, &Label)> {
    match zone.role() {
        Role::Member { catalog, label, .. } => Some((zone.id(), zone.apex(), catalog, label)),
        _ => None,
    }
}

/// The catalog zone of the first sync that `payload` holds, at any depth of its batches and thaws,
/// itself included.
fn sync_in(payload: &Payload) -> Option<&ZoneId> {
    match payload {
        Payload::CatalogSync { catalog, .. } => Some(catalog),
        Payload::Batch(members) | Payload::Thaw { files: members, .. } => {
            members.iter().find_map(sync_in)
        }
        _ => None,
    }
}

/// The refusal of a sync whose deletion of the copy of the fresh member `id` failed for `why`.
fn fresh_refusal(manager: &ConfigManager, id: &ZoneId, why: &str) -> CommandError {
    CommandError::ZoneState(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(id.as_str()),
        "zone",
        format!(
            "the copy that an earlier zone {id} left on the state root could not be deleted \
             ({why}), and the new member would serve it after a restart. Make the directory of \
             the zone on the state root writable, and the next sync tries again"
        ),
    ))
}

/// The path of the `zone.toml` of zone `id`.
fn meta_of(id: &ZoneId) -> PathBuf {
    Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META)
}

/// `text` as one TOML string, with every escape that TOML needs.
fn toml_string(text: &str) -> String {
    toml_edit::Value::from(text).to_string()
}

/// The groups `groups` as one TOML array of strings.
fn toml_groups(groups: &[zone::catalog::GroupValue]) -> String {
    let array: toml_edit::Array = groups.iter().map(|group| group.as_str()).collect();
    array.to_string()
}

/// The name `name` as `zone.toml` writes it: the text form of a master file, with its escapes,
/// and no dot at the end.
fn name_text(name: &Name<'_>) -> String {
    let text = name.to_string();
    match text.strip_suffix('.') {
        Some(stripped) if !stripped.is_empty() => stripped.to_owned(),
        _ => text,
    }
}

/// The `zone.toml` of the new member `add` of catalog zone `catalog`: the five keys of the sync.
fn member_text(catalog: &ZoneId, add: &NewMember) -> String {
    let mut text = format!(
        "{}\nname = {}\nkind = {}\nmember_of = {}\nmember_label = {}\n",
        written_line(catalog.as_str()),
        toml_string(&name_text(add.name())),
        toml_string(settings::zones::SECONDARY),
        toml_string(catalog.as_str()),
        toml_string(&add.label().to_string()),
    );
    if !add.groups().is_empty() {
        text.push_str(&format!("member_groups = {}\n", toml_groups(add.groups())));
    }
    text
}

/// The first line of the `zone.toml` of a member that the sync of catalog zone `catalog` wrote.
fn written_line(catalog: &str) -> String {
    format!("# Written by the catalog zone {catalog}.")
}

/// `text`, the `zone.toml` of a member that a `coo` moves to catalog zone `catalog`, with its first
/// line naming `catalog` where that line is the one that the sync wrote for the catalog zone that
/// `member_of` names now. A line that the operator wrote stays, and so does the first line of a
/// text that does not read.
fn moved_line(text: &str, catalog: &ZoneId) -> String {
    // A byte order mark belongs to the file, not to its first line, and it stays.
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mark = &text[..text.len() - body.len()];
    let document = settings::toml_text::editable(text).ok();
    let old = document
        .as_ref()
        .and_then(|document| document.get("member_of"))
        .and_then(|item| item.as_str());
    // The CR of a line end of CRLF is not part of the line that the sync wrote, and it stays.
    let first = body
        .split_once('\n')
        .map(|(first, rest)| match first.strip_suffix('\r') {
            Some(first) => (first, "\r\n", rest),
            None => (first, "\n", rest),
        });
    match (old, first) {
        (Some(old), Some((first, end, rest))) if first == written_line(old) => {
            format!("{mark}{}{end}{rest}", written_line(catalog.as_str()))
        }
        _ => text.to_owned(),
    }
}

/// `text`, the `zone.toml` at `file` of the member of `change`, with the keys that the change
/// names set, and `member_groups` taken out where it holds no group. Every other line stays.
fn changed_text(file: &Path, text: &str, change: &MemberChange) -> Result<String, ConfigError> {
    let mut text = text.to_owned();
    if let Some(catalog) = change.catalog() {
        text = moved_line(&text, catalog);
        text =
            settings::edit::set_in_text(file, &text, "member_of", &toml_string(catalog.as_str()))?;
    }
    if let Some(label) = change.label() {
        text = settings::edit::set_in_text(
            file,
            &text,
            "member_label",
            &toml_string(&label.to_string()),
        )?;
    }
    match change.groups() {
        [] => settings::edit::unset_in_text(file, &text, "member_groups", None),
        groups => settings::edit::set_in_text(file, &text, "member_groups", &toml_groups(groups)),
    }
}
