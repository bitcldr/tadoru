//! The end of an update whose version is prepared: the row, the name and the publication, or the
//! take-back of its frame. The first try and each later one go the same way.

use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};

use settings::live::Live;
use tadoru_core::{CommandId, UnixSeconds};
use zone::journal::Transaction;
use zone::{Zone, ZoneId, Zones};
use zone_store::journal::Encoded;

use super::{Ends, NotWritten, hooks};
use crate::command::Locked;
use crate::command::journal::updates::{Append, JournalEnd, Served};
use crate::command::signing::renew::{End, Filed, other_row, same_row, shared, waits};
use crate::command::signing::start::names;
use crate::command::signing::unsettled::{CommandEnd, JournalWork, Open};
use crate::command::witness::lists::{EmptiedLists, PublishedAs};

/// Why a command whose frame was taken back is `failed`.
const TAKEN_BACK: &str =
    "the disk failed at the write of the change, so the change is not in the zone";

/// Why no later turn ends the update of a zone that stopped.
const STOPPED: &str = "the zone is stopped, so only a restart of the server ends the update";

impl JournalWork {
    /// Append the frame. An error, or no return, leaves it not known whether the disk has it.
    pub(super) fn append(
        &self,
        transactions: &[Transaction],
        encoded: Encoded,
    ) -> Result<(), Append> {
        let mut written = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, history) = written.journal.append_signed(transactions, encoded)?;
        hooks::after(hooks::Step::Append);
        written.history = Some(history);
        Ok(())
    }
}

impl Locked<'_> {
    /// Try again to end the update that the zone `id` owes.
    pub(in crate::command::signing) fn settle_journal(
        &self,
        live: &Live,
        id: &ZoneId,
        work: &JournalWork,
    ) -> Result<(), End> {
        let command = work.ends.command();
        if !work.has_frame() {
            self.take_back(id, work)?;
            let now = self.wall_now();
            // Where the ledger does not take the end, the zone owes it.
            match &work.ends {
                // The stop came before the row, so the ledger has nothing to end.
                _ if !work.has_row.load(Ordering::Relaxed) => {}
                Ends::Records(end) => self.refuse_records(id, end, TAKEN_BACK, now),
                Ends::Command(command) => {
                    let end = CommandEnd::Failed(String::from(TAKEN_BACK));
                    let _ = self.give_end(id, command, end, now);
                }
            }
            tracing::info!(
                zone = id.as_str(),
                command = command.as_str(),
                "an update whose write failed is not on the disk, so the zone takes updates again"
            );
            return Ok(());
        }
        let served = self.serve_work(live, id, work, None)?;
        let ended = self.end_work(id, work, served, self.wall_now());
        // An end that the ledger holds as failed is one too, so the zone goes on.
        if let Err(NotWritten::Unknown(why)) = ended {
            return waits(why);
        }
        tracing::info!(
            zone = id.as_str(),
            command = command.as_str(),
            "an update whose result was not known serves now"
        );
        Ok(())
    }

    /// End `command`, a freeze whose frame is not on the disk, as `failed`. The zone waits for nothing
    /// of it.
    pub(in crate::command::signing) fn ends_unwritten(&self, command: &CommandId, problem: &str) {
        let now = UnixSeconds::new(self.wall_now());
        if let Err(error) = self.control.fail_unwritten(command, problem, now) {
            tracing::warn!(
                command = command.as_str(),
                error = error.to_string(),
                "the ledger did not take the end of a change that is not in its zone, so the next \
                 start ends it"
            );
        }
    }

    /// Prove that the frame of `work`, whose append has no known end, is not on the disk. The zone
    /// then owes nothing, and the result of the update is known. The row is not asked: no step after
    /// the append ran.
    pub(super) fn take_back(&self, id: &ZoneId, work: &JournalWork) -> Result<(), End> {
        let mut written = work.journal.lock().unwrap_or_else(PoisonError::into_inner);
        written.take_back().map_err(End::Waits)?;
        let header = &work.file.header;
        self.discard_prepared(id, (header.version(), header.made()));
        self.owe(id, None);
        self.unsettled().end_doubt(work.ends.command());
        Ok(())
    }

    /// Move the row of the zone `id` to the version of `work`, whose frame is on the disk, and give
    /// the clients the version. `ready` is the set with the version, where this turn made it already.
    /// The work stays until the clients have the version. No clock is asked: the frame decided.
    pub(super) fn serve_work(
        &self,
        live: &Live,
        id: &ZoneId,
        work: &JournalWork,
        ready: Option<(Zones, EmptiedLists)>,
    ) -> Result<Served, End> {
        let is_first = ready.is_some();
        let published = live.snapshot();
        let now = shared(&published, id);
        // The stop is recorded before the clients have it, so its publication can be left.
        if let Some(reason) = self.zone_book().stop_reason(id) {
            if now.is_some_and(|zone| zone.explicit_stop().is_none()) {
                self.stop_zone(id, &reason);
            }
            return waits(STOPPED);
        }
        // No generation runs beside this work, so another zone here has no version of it.
        let is_own =
            |now: &Arc<Zone>| Arc::ptr_eq(now, &work.source) || Arc::ptr_eq(now, &work.version);
        if !now.is_some_and(is_own) {
            return waits(STOPPED);
        }
        let (zones, emptied) = match ready {
            Some(ready) => ready,
            None => {
                // Its own room is the one that it takes now.
                self.leave_room_but(Some(id));
                let set = self.set_of(&published, &work.version);
                self.leave_room_but(None);
                self.listed(set.map_err(End::Waits)?, PublishedAs::Versions(&[], &[]))
            }
        };
        self.move_row(id, work, is_first)?;
        hooks::after(hooks::Step::Row);
        // The version serves in each case, because its row names it. A file that is lost or waits for
        // its name is open work, which the next renewal ends.
        let filed = self.rename_next(&work.version, &work.file);
        if matches!(filed, Ok(Filed::Named | Filed::Waits)) {
            self.renewal_marks.found(id);
        }
        let written = work.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(history) = written.history else {
            return waits("the frame of the update is not on the disk");
        };
        let served = self.serve_append(
            live,
            id,
            zones,
            (&written.journal, work.revision),
            (work.place, history),
            work.carried,
            Some(&work.source),
        );
        emptied.log(*self);
        hooks::after(hooks::Step::Served);
        let end = JournalEnd {
            sequence: work.frame.sequence,
            last: Some(work.frame),
        };
        let source = work.version.source_digest();
        self.unsettled()
            .ends_at(id, work.place.journal, end, source);
        let is_named = matches!(filed, Ok(Filed::Named));
        self.owe(
            id,
            (!is_named).then(|| Open::Rename(Arc::clone(&work.file))),
        );
        Ok(served)
    }

    /// Make the row name the version of `work`. An error of a write does not say which row stands, so
    /// the row is proven then, and written again only over the row that the version was made on. Any
    /// other row stops the zone, and the work stays: only a restart ends it.
    fn move_row(&self, id: &ZoneId, work: &JournalWork, is_first: bool) -> Result<(), End> {
        let active = self.generations.current()?;
        let write = || {
            let now = UnixSeconds::new(self.wall_now());
            self.on_store(active, |store, basis| {
                store.serve_signed(std::slice::from_ref(&work.serve), basis, now)
            })
        };
        if is_first {
            match write() {
                Ok(_) => return Ok(()),
                Err(error) => tracing::warn!(
                    zone = id.as_str(),
                    error = error.to_string(),
                    "the row of an update gave an error, so the server reads which row stands"
                ),
            }
        }
        let row = self.proven_row(work.version.apex(), active)?;
        let header = &work.file.header;
        if names(row.as_ref(), header) {
            return Ok(());
        }
        if same_row(row.as_ref(), work.base.as_ref()) {
            write()?;
            return Ok(());
        }
        let reason = other_row(row.as_ref(), work.base.as_ref(), header);
        self.stop_zone(id, &reason);
        waits(reason)
    }

    /// The result of an update of the zone `id` is not known, so its client gets no answer. A zone
    /// that stopped waits for a restart, so nothing else is promised for it.
    pub(super) fn not_known(&self, id: &ZoneId, why: &str) -> NotWritten {
        let is_stopped = self.zone_book().is_stopped(id);
        let reason = match is_stopped {
            true => format!(
                "the server does not know the result of the update, so no update of zone {id} gets \
                 an answer: {why}"
            ),
            false => format!(
                "the server does not know the result of the update, so no update of zone {id} gets \
                 an answer until a later try works: {why}. The server tries again each minute. Make \
                 sure that the disk is healthy"
            ),
        };
        NotWritten::Unknown(reason)
    }
}
