//! The start of a local root: the copy of the root on the disk, read by the rules of
//! [`RootRecords`], verified as `require`, judged by the serial witness, and counted with the set
//! that the start serves, in that order, whatever `enabled` and the use of the revision. The book
//! takes it once the start published, with the next generation.
//!
//! - No copy, or a mount at the directory: the book holds no copy.
//! - A copy that does not read, the file of an earlier secondary at the id among them: a damaged
//!   copy goes to `secondary.zone.damaged`, and the book holds no copy.
//! - A copy whose ZONEMD verification is not `Verified`: it goes to `secondary.zone.damaged`
//!   whatever its mark, because a copy of the root never feeds the walk unverified. A move aside
//!   that fails leaves no copy in the book either.
//! - A copy that the witness refuses (a stop, `SameSerial`, `Behind`): the book holds no copy, and
//!   the file stays for the operator, as for a load that the witness refuses.
//! - A copy past the budget of the set that the start serves, with the copies of the secondaries
//!   in it: the book holds no copy, its row is not written, and the file stays.
//! - Else the row that the copy needs is written before the publish, and a row that fails refuses
//!   the start. A copy past its deadline is taken with its deadline in the past, so the walk does
//!   not use it until a check that works.

use std::sync::Arc;

use dns_proto::Serial;
use zone::copy::{CopyDeadline, CopyStamp, CopyTimers, RootRecords};
use zone::zonemd::ZonemdOutcome;
use zone::{ZoneId, Zones};
use zone_store::secondary_copies::{CopyUnread, PlaceError, Stored};

use super::super::seconds_until;
use super::Noted;
use crate::command::applying::Purpose;
use crate::command::witness::copies::CopyJudged;
use crate::command::{CommandError, Locked, Shut, ZonesHandle};
use settings::live::Snapshot;
use settings::local_root_state::{HeldRoot, RootGeneration, StartCheck};
use settings::zonemd_check::{Verification, judged};
use settings::zones::ZonemdPolicy;

/// What [`ZonesHandle::set_aside_root`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAside {
    /// The book dropped the copy, and its file went to `secondary.zone.damaged`. Whether a file
    /// stood there to move.
    Moved(bool),
    /// The book holds no copy that the start took at that id, serial and generation, so nothing
    /// moved: a load put another copy in its place, or the copy went.
    NotHeld,
    /// The applier is closed for a stop of the server, so nothing moved.
    Stopping,
    /// A change of signed zones is not at its end, so nothing moved.
    NotSettled,
}

impl Locked<'_> {
    /// The copy of the local root of `snapshot` that the start takes, as the module documentation
    /// says, at `now`, the wall clock of the start, beside `zones`, the set that the start
    /// serves with the copies of the secondaries in it.
    ///
    /// # Errors
    ///
    /// The failed write of the row of the copy. The start refuses then, as for a row of a
    /// secondary.
    pub(in crate::command) fn root_at_start(
        &self,
        snapshot: &Snapshot,
        zones: &Zones,
        now: i64,
    ) -> Result<Option<HeldRoot>, CommandError> {
        let Some(zone) = snapshot.local_root.as_ref() else {
            return Ok(None);
        };
        let id = zone.id();
        let state_root = &self.roots.state.path;
        match zone_store::secondary_copies::remove_strays(state_root, id) {
            Ok(strays) if !strays.is_empty() => {
                tracing::info!(zone = %id, files = ?strays, "the start deleted the temporary files of a copy that a crash left");
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(zone = %id, %error, "the start could not delete the temporary files of a copy");
            }
        }
        let read = zone_store::secondary_copies::read_root_at_start(state_root, id);
        let Some(stored) = self.stored_root(id, read) else {
            return Ok(None);
        };
        let at = crate::command::witness::system_time(now);
        let serial = stored.copy().serial();
        let judged = judged(
            ZonemdPolicy::Require,
            Verification::of_root(stored.copy()),
            serial,
            at,
        );
        if !matches!(judged.verification.outcome, ZonemdOutcome::Verified { .. }) {
            let reported = &judged.reported;
            let moved = self.root_aside(id);
            tracing::warn!(
                zone = %id,
                file = %zone_store::secondary_copies::path(state_root, id).display(),
                reason = %reported.outcome.reason().unwrap_or_else(|| reported.outcome.as_str()),
                detail = %reported.detail,
                moved_aside = moved.as_ref().is_ok_and(|moved| *moved),
                "the saved copy of the local root fails its ZONEMD verification, so the walk starts with no copy and a try starts at once"
            );
            return Ok(None);
        }
        let header = stored.header();
        let (from, transferred, expires) = (header.from(), header.transferred(), header.expires());
        let timers = CopyTimers::of(stored.copy().soa(), zone.bounds());
        let expire = super::load::expire_seconds(&timers).max(seconds_until(transferred, expires));
        let digest = stored.copy().digest();
        let row = match self.judge_copy_at(super::load::root_at(id, serial), digest, expire, now) {
            Ok(CopyJudged::Unjudged) => None,
            Ok(CopyJudged::Same { expire }) => expire,
            Ok(CopyJudged::Row(row)) => Some(row),
            Err(refused) => {
                tracing::warn!(zone = %id, serial = serial.value(), reason = %refused, "the copy of the local root does not serve: the serial witness refuses it, and its file stays");
                return Ok(None);
            }
        };
        if let Err(refused) = zones.room_for(stored.copy().received_len()) {
            tracing::warn!(zone = %id, serial = serial.value(), %refused, "the copy of the local root does not serve: the set has no room for its records, and its file stays");
            return Ok(None);
        }
        if let Some(row) = &row {
            self.write_copy_row(id, row).map_err(|error| {
                CommandError::Storage(state::StoreError::Failed {
                    operation: "writing the serial witness of the copy of the local root at a start",
                    problem: error.to_string(),
                })
            })?;
        }
        let deadline = stored.deadline();
        if deadline <= at {
            tracing::warn!(zone = %id, serial = serial.value(), deadline = %file_io::moment::to_datetime(deadline), "the copy of the local root expired, so the walk does not use it until a check that works");
        }
        let checked = stored.checked().unwrap_or(transferred);
        let stamp = CopyStamp::new(from, stored.header().over(), transferred, checked);
        let start = StartCheck::new(
            ZonemdPolicy::Require,
            Some(judged.reported.clone()),
            false,
            header.mark().is_some() && judged.judged.ok() == header.mark(),
        );
        Ok(Some(HeldRoot::new(
            Arc::new(stored.into_copy()),
            digest,
            CopyDeadline::new(deadline),
            stamp,
            Some(start),
        )))
    }

    /// Hold `copy`, the copy that the start took or none, in the book with the next generation,
    /// once the start published, and note the local root of the revision in force: the token,
    /// the cell of the records that the set leaves free, and the state of `Live`.
    pub(in crate::command) fn keep_start_root(&self, copy: Option<HeldRoot>) {
        let published = self.live.as_ref().map(|live| live.snapshot());
        let (records, state) = {
            let mut book = self.zone_book().root();
            book.generation = book.generation.next();
            let generation = book.generation;
            book.copy = copy.map(|held| held.with_generation(generation));
            if let Some(published) = &published {
                book.noted = Noted::of(published, book.noted.as_ref());
                book.revision = Some(published.revision.value());
            }
            let records = book.copy.as_ref().map(|held| Arc::clone(held.records()));
            (
                records,
                published.as_ref().map(|published| book.state(published)),
            )
        };
        self.reserve_root(records.as_deref());
        if let Some(state) = state {
            self.publish_root_state(state);
        }
    }

    /// The copy of the root at `id` on the disk that `read` gave, or `None` where there is none
    /// or it does not read. A copy that is damaged goes aside to `secondary.zone.damaged`.
    fn stored_root(
        &self,
        id: &ZoneId,
        read: Result<Option<Stored<RootRecords>>, CopyUnread>,
    ) -> Option<Stored<RootRecords>> {
        let unread = match read {
            Ok(stored) => {
                if let Some(unchecked) = stored.as_ref().and_then(Stored::unchecked) {
                    tracing::warn!(zone = %id, reason = %unchecked, "the last check of the copy of the local root counts for nothing, so the copy holds to the deadline of its load");
                }
                return stored;
            }
            Err(unread) => unread,
        };
        let path = zone_store::secondary_copies::path(&self.roots.state.path, id);
        if let CopyUnread::Place(place @ PlaceError::MountPoint(_)) = &unread {
            tracing::error!(zone = %id, file = %path.display(), reason = %place, "a mount stands at the directory of the local root, so the start takes no copy there and the walk starts with no copy");
            return None;
        }
        let moved = match unread.damaged() {
            true => self.root_aside(id),
            false => Ok(false),
        };
        tracing::warn!(
            zone = %id,
            file = %path.display(),
            reason = %unread,
            moved_aside = moved.unwrap_or(false),
            "the copy of the local root does not read, so the walk starts with no copy"
        );
        None
    }

    /// Move the copy of the root at `id` to `secondary.zone.damaged`, with the log of a failure.
    fn root_aside(&self, id: &ZoneId) -> Result<bool, PlaceError> {
        zone_store::secondary_copies::set_aside(&self.roots.state.path, id).inspect_err(|error| {
            tracing::warn!(zone = %id, %error, "the copy of the local root could not be moved aside, so the move did not finish and the copy can stand at either name");
        })
    }
}

impl ZonesHandle<'_> {
    /// Move aside the copy of the local root `id` at `serial` that the start took with
    /// `generation`, which the walk refused to build: the book drops it, the cell of the records
    /// that the set leaves free goes to 0, the state of `Live` follows with no move of the
    /// generation, since nothing was installed from it, and the file goes to
    /// `secondary.zone.damaged` where its header names `serial`. A copy that a load put in the book
    /// does not match, so a call that comes late moves nothing. A load cut short after its rename
    /// leaves the copy of another serial on the disk: the book drops its copy alone, and the file
    /// stays, as [`RootAside::Moved`] with `false`.
    ///
    /// # Errors
    ///
    /// The move of the file that failed. The book dropped the copy all the same.
    pub fn set_aside_root(
        self,
        id: &ZoneId,
        serial: Serial,
        generation: RootGeneration,
    ) -> Result<RootAside, PlaceError> {
        let applying = match self.manager.hold_for(Purpose::Write) {
            Ok(applying) => applying,
            Err(Shut::Stopping) => return Ok(RootAside::Stopping),
            Err(Shut::NotSettled { .. }) => return Ok(RootAside::NotSettled),
        };
        let locked = applying.locked();
        let published = self.manager.live.as_ref().map(|live| live.snapshot());
        if let Some(published) = &published {
            locked.noted_root(published);
        }
        let state = {
            let mut book = locked.zone_book().root();
            let matches = book.copy.as_ref().is_some_and(|held| {
                held.records().id() == id
                    && held.serial() == serial
                    && held.generation() == generation
                    && held.start().is_some()
            });
            if !matches {
                return Ok(RootAside::NotHeld);
            }
            book.copy = None;
            published.as_ref().map(|published| book.state(published))
        };
        locked.reserve_root(None);
        if let Some(state) = state {
            locked.publish_root_state(state);
        }
        let stored = zone_store::secondary_copies::stored_serial(&locked.roots.state.path, id)?;
        if stored != Some(serial) {
            return Ok(RootAside::Moved(false));
        }
        locked.root_aside(id).map(RootAside::Moved)
    }
}
