//! The load and the check of the copy of the root under the lock of the applier.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::{Name, Serial};
use zone::copy::{CopyDeadline, CopyStamp, CopyTimers, RootRecords};
use zone::{ContentDigest, ZoneId};
use zone_store::secondary_copies::{Checked, Staged};

#[cfg(test)]
use super::super::hooks;
use super::super::{AskHolds, CheckRefused, Committed, CopyTransfer, Ended, LoadRefused};
use super::{Took, late, refusal};
use crate::command::witness::copies::{CopyAt, CopyJudged};
use crate::command::{ConfigManager, Locked, ZonesHandle};
use settings::local_root_state::HeldRoot;

/// A copy of the root that the try of a local root loads ([`ZonesHandle::load_root`]).
pub struct RootLoad {
    pub id: ZoneId,
    /// The token of the try ([`super::LocalRootState::since`]).
    pub since: tadoru_core::Revision,
    pub records: RootRecords,
    /// The witness digest of `records` ([`RootRecords::digest`]), taken before the load, so no
    /// pass over the copy runs under the lock.
    pub digest: ContentDigest,
    /// The text of the copy, written to its temporary file and synced, with the mark of its
    /// ZONEMD verification, which is always `require`.
    pub staged: Staged,
    pub from: SocketAddr,
    pub transferred: SystemTime,
    pub transfer: CopyTransfer,
    /// The deadline of the try.
    pub deadline: Instant,
    /// The seconds of EDNS EXPIRE in the answer of the source, or `None`.
    pub expire: Option<u32>,
    /// Whether the try still holds, which the lock asks before anything is written.
    pub holds: Box<dyn Fn() -> AskHolds + Send + Sync>,
}

impl std::fmt::Debug for RootLoad {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("RootLoad")
            .field("id", &self.id)
            .field("since", &self.since)
            .field("serial", &self.records.serial())
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

/// What a load of a copy of the root did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootLoaded {
    /// The book holds the new copy at `serial`.
    Served { serial: Serial },
    /// The book held this copy already: the try is a check that worked, and the generation moved,
    /// so the copy is in force again.
    Current { serial: Serial },
}

/// A check of the copy of the root that worked: the serial that the source holds, the source, the
/// moment of the check, and the EDNS EXPIRE of its answer.
pub struct RootCheck {
    pub since: tadoru_core::Revision,
    pub serial: Serial,
    pub from: SocketAddr,
    pub at: SystemTime,
    pub expire: Option<u32>,
    pub holds: Box<dyn Fn() -> AskHolds + Send + Sync>,
}

impl std::fmt::Debug for RootCheck {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("RootCheck")
            .field("since", &self.since)
            .field("serial", &self.serial)
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl ZonesHandle<'_> {
    /// Load `load`, a copy of the root, at `now`, in the order of the module documentation, under
    /// the lock of the applier.
    ///
    /// # Errors
    ///
    /// The step that refused or failed. Each leaves the copy before in the book.
    pub fn load_root(
        self,
        load: RootLoad,
        now: UnixSeconds,
    ) -> Result<Committed<RootLoaded, HeldRoot>, LoadRefused> {
        // The caller takes the digest before the lock. A test build holds it to the records, with
        // that pass outside the lock.
        debug_assert_eq!(
            load.digest,
            load.records.digest(),
            "the digest of a load of the root is not the digest of its records"
        );
        match self.manager.load_root_ended(load, now.value()) {
            Ok(loaded) => Ok(loaded),
            Err(Ended::Refused(refused)) => Err(refused),
            #[cfg(test)]
            Err(Ended::Crashed) => Err(LoadRefused::Stopping),
        }
    }

    /// Take `check`, a check of the copy of the local root `id` that worked, at `now`: step 1 of a
    /// load, a copy in the book at the serial of the check, then the row where the clamps need a
    /// larger EXPIRE, then `secondary.checked`, then the deadline and the last check of the copy.
    /// No generation moves.
    ///
    /// # Errors
    ///
    /// A refusal writes nothing: [`CheckRefused::NotHeld`], and the refusals of step 1 of a load
    /// and of the witness as [`CheckRefused::Refused`]. A failed write of the row writes nothing
    /// more, and a failed write of the check moves no deadline.
    pub fn checked_root(
        self,
        id: &ZoneId,
        check: &RootCheck,
        now: UnixSeconds,
    ) -> Result<HeldRoot, CheckRefused> {
        let manager = self.manager;
        #[cfg(test)]
        hooks::before_lock(manager);
        let applying = manager
            .hold_applying()
            .map_err(|_| CheckRefused::Stopping)?;
        let locked = applying.locked();
        refusal(check.holds.as_ref()).map_err(CheckRefused::Refused)?;
        let not_held = || CheckRefused::NotHeld {
            id: id.clone(),
            serial: check.serial,
        };
        let Some(live) = &manager.live else {
            return Err(not_held());
        };
        let published = live.snapshot();
        let zone = locked
            .root_asks(&published, id, check.since.value(), check.from)
            .map_err(CheckRefused::Refused)?;
        let Some(held) = locked
            .zone_book()
            .root()
            .copy
            .clone()
            .filter(|held| held.records().id() == id && held.serial() == check.serial)
        else {
            return Err(not_held());
        };
        let timers = CopyTimers::of(held.records().soa(), zone.bounds());
        let expires = timers.after_check(check.at, check.expire, held.deadline().at());
        let expire = expire_seconds(&timers).max(super::super::seconds_until(check.at, expires));
        let judged = locked
            .judge_copy_at(
                root_at(id, check.serial),
                held.digest(),
                expire,
                now.value(),
            )
            .map_err(CheckRefused::Refused)?;
        let row = match judged {
            CopyJudged::Unjudged | CopyJudged::Same { expire: None } => None,
            CopyJudged::Same { expire: Some(row) } | CopyJudged::Row(row) => Some(row),
        };
        if let Some(row) = &row {
            locked.write_copy_row(id, row).map_err(CheckRefused::Row)?;
        }
        let checked = Checked::new(check.serial, check.at, expires, check.from);
        zone_store::secondary_copies::write_checked(&manager.roots.state.path, id, &checked)
            .map_err(CheckRefused::Write)?;
        held.deadline().set(expires);
        held.stamp().set_checked(check.at);
        Ok(held)
    }
}

impl ConfigManager {
    /// The steps of [`ZonesHandle::load_root`], with the crash of a test.
    fn load_root_ended(
        &self,
        mut load: RootLoad,
        now: i64,
    ) -> Result<Committed<RootLoaded, HeldRoot>, Ended> {
        #[cfg(test)]
        hooks::before_lock(self);
        let applying = self.hold_applying().map_err(|_| LoadRefused::Stopping)?;
        let locked = applying.locked();
        let id = load.id.clone();
        let serial = load.records.serial();
        // Step 1: the try still holds, for the local root in force.
        if late(load.deadline) {
            return Err(LoadRefused::Late.into());
        }
        refusal(load.holds.as_ref())?;
        let Some(live) = &self.live else {
            return Err(LoadRefused::Gone(super::CopyGone::LocalRoot(id)).into());
        };
        let published = live.snapshot();
        let zone = locked.root_asks(&published, &id, load.since.value(), load.from)?;
        let timers = CopyTimers::of(load.records.soa(), zone.bounds());
        let expires = timers.after_load(load.transferred, load.expire);
        load.staged
            .set_expires(expires)
            .map_err(LoadRefused::Source)?;
        // Step 2: the serial witness, which judges the copy first.
        let expire =
            expire_seconds(&timers).max(super::super::seconds_until(load.transferred, expires));
        let judged = locked.judge_copy_at(root_at(&id, serial), load.digest, expire, now)?;
        let book_digest = locked
            .zone_book()
            .root()
            .copy
            .as_ref()
            .filter(|held| held.records().id() == &id && held.serial() == serial)
            .map(|held| held.digest());
        let took = Took {
            from: load.from,
            transferred: load.transferred,
            expires,
        };
        let row = match judged {
            CopyJudged::Same { expire } if book_digest == Some(load.digest) => {
                return self.current(&locked, &id, load, expire.as_ref(), &took);
            }
            // The book holds this serial with other records, and one serial never names two
            // contents.
            CopyJudged::Same { .. } if book_digest.is_some() => {
                return Err(LoadRefused::SameSerial { serial }.into());
            }
            CopyJudged::Same { expire } => expire,
            CopyJudged::Row(row)
                if row.adopts() && book_digest.is_some_and(|held| held != load.digest) =>
            {
                return Err(LoadRefused::SameSerial { serial }.into());
            }
            CopyJudged::Row(row) => Some(row),
            CopyJudged::Unjudged => None,
        };
        // Step 3: the budget of the set beside the held zones, before anything is written.
        locked
            .root_room(&applying, &published, load.records.received_len())
            .inspect_err(|refused| {
                tracing::warn!(
                    zone = %id,
                    serial = serial.value(),
                    %refused,
                    "a copy of the local root does not load: the set has no room for its records"
                );
            })?;
        // Step 4: the source.
        #[cfg(test)]
        hooks::fail_at(hooks::Step::Source).map_err(LoadRefused::Source)?;
        let installed = load.staged.install().map_err(LoadRefused::Source)?;
        #[cfg(test)]
        if hooks::crashes_after(hooks::Step::Source) {
            return Err(Ended::Crashed);
        }
        // Step 5: the check.
        let check = Checked::new(serial, load.transferred, expires, load.from);
        #[cfg(test)]
        hooks::fail_at(hooks::Step::Check).map_err(LoadRefused::Check)?;
        installed
            .write_checked(&check)
            .map_err(LoadRefused::Check)?;
        #[cfg(test)]
        if hooks::crashes_after(hooks::Step::Check) {
            return Err(Ended::Crashed);
        }
        // Step 6: the row.
        #[cfg(test)]
        hooks::fail_at(hooks::Step::Row).map_err(row_failed)?;
        if let Some(row) = &row {
            locked.write_copy_row(&id, row).map_err(LoadRefused::Row)?;
        }
        #[cfg(test)]
        if hooks::crashes_after(hooks::Step::Row) {
            return Err(Ended::Crashed);
        }
        // Step 7: the book, with no publish of the zones.
        let held = HeldRoot::new(
            Arc::new(load.records),
            load.digest,
            CopyDeadline::new(expires),
            CopyStamp::new(took.from, took.transferred, took.transferred),
            None,
        );
        let held = locked.keep_root(held, &published);
        tracing::info!(
            zone = %id,
            serial = serial.value(),
            from = %took.from,
            "a secondary zone loaded a new copy"
        );
        Ok(Committed::new(RootLoaded::Served { serial }, held))
    }

    /// A load of the copy that the book holds at the serial and the digest of the row: the row
    /// where it moves, the file with its mark, the check, and the generation moves.
    fn current(
        &self,
        locked: &Locked<'_>,
        id: &ZoneId,
        load: RootLoad,
        row: Option<&crate::command::witness::copies::CopyRow>,
        took: &Took,
    ) -> Result<Committed<RootLoaded, HeldRoot>, Ended> {
        let serial = load.records.serial();
        if let Some(row) = row {
            locked.write_copy_row(id, row).map_err(LoadRefused::Row)?;
        }
        #[cfg(test)]
        let installed = hooks::fail_at(hooks::Step::Source).and_then(|()| load.staged.install());
        #[cfg(not(test))]
        let installed = load.staged.install();
        let check = Checked::new(serial, took.transferred, took.expires, took.from);
        let checked = match &installed {
            Ok(installed) => installed.write_checked(&check),
            Err(_) => {
                zone_store::secondary_copies::write_checked(&self.roots.state.path, id, &check)
            }
        };
        installed.map_err(LoadRefused::Source)?;
        checked.map_err(LoadRefused::Check)?;
        let Some(live) = &self.live else {
            return Err(LoadRefused::Gone(super::CopyGone::LocalRoot(id.clone())).into());
        };
        let Some(held) = locked.zone_book().root().copy.clone() else {
            return Err(LoadRefused::Gone(super::CopyGone::LocalRoot(id.clone())).into());
        };
        held.deadline().set(took.expires);
        held.stamp().raise_floor(took.transferred);
        held.stamp().set_checked(took.transferred);
        // The copy is now one that a load took, so the move aside of a copy that the start took no
        // longer matches it.
        let held = held.without_start();
        let held = locked.keep_root(held, &live.snapshot());
        Ok(Committed::new(RootLoaded::Current { serial }, held))
    }
}

impl Locked<'_> {
    /// Put `held` in the book with the next generation, set the cell of the records that each
    /// set leaves free, publish the state of the book for `published`, and give the copy that the
    /// book holds.
    fn keep_root(&self, held: HeldRoot, published: &settings::live::Snapshot) -> HeldRoot {
        let (held, state) = {
            let mut book = self.zone_book().root();
            book.generation = book.generation.next();
            let held = held.with_generation(book.generation);
            book.copy = Some(held.clone());
            (held, book.state(published))
        };
        self.reserve_root(Some(held.records()));
        self.publish_root_state(state);
        held
    }

    /// Whether the records of a copy of the root fit the budget of a set beside the zones of
    /// `published`, which the load leaves in force, and beside the set with the held zones, as the
    /// next generation reads them. Each count takes the new records in place of the copy before.
    ///
    /// # Errors
    ///
    /// [`LoadRefused::Set`] past the budget of either set, and [`LoadRefused::Held`] where a held
    /// zone does not read.
    fn root_room(
        &self,
        applying: &crate::command::applying::Applying<'_>,
        published: &settings::live::Snapshot,
        records: usize,
    ) -> Result<(), LoadRefused> {
        published
            .zones
            .room_for(records)
            .map_err(LoadRefused::Set)?;
        let held = self
            .held_replays_of_root(applying)
            .map_err(LoadRefused::Held)?;
        if let Some(base) = self.base_with_held(published, held) {
            base.room_for(records).map_err(LoadRefused::Set)?;
        }
        Ok(())
    }
}

/// The copy of the root at `id`, as the serial witness judges it: at the root, at `serial`.
pub(super) fn root_at(id: &ZoneId, serial: Serial) -> CopyAt<'_> {
    CopyAt {
        id,
        apex: Name::root(),
        serial,
    }
}

/// E, the expire of the copy after the clamps, in seconds.
pub(super) fn expire_seconds(timers: &CopyTimers) -> u32 {
    u32::try_from(timers.expire().as_secs()).unwrap_or(u32::MAX)
}

/// The failure of the row of a test, as a failed write of the row.
#[cfg(test)]
fn row_failed(_: zone_store::secondary_copies::PlaceError) -> LoadRefused {
    LoadRefused::Row(state::StoreError::Failed {
        operation: "writing the serial witness of a copy of the root",
        problem: String::from("the test fails this step"),
    })
}
