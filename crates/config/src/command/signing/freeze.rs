//! The freeze of a signed or a held zone: what ends before it, and its frame.
//!
//! A freeze changes no record, so the zone keeps its version, its signatures and its row. Its frame
//! needs an owner all the same: after an append with no known end, a later frame can come after a
//! freeze that nobody sees.

use std::sync::{Arc, Mutex, PoisonError};

use dns_proto::Serial;
use state::JournalPlace;
use tadoru_core::CommandId;
use zone::ZoneId;

use super::renew::End;
use super::unsettled::{FreezeWork, Open, Written};
use crate::command::journal::updates::{Append, OpenJournal};
use crate::command::zone_files::freeze::refused;
use crate::command::{CommandError, Locked};

/// Why a freeze whose frame was taken back is `failed`.
const TAKEN_BACK: &str = "the disk failed at the write of the freeze, so the zone is not frozen";

impl Locked<'_> {
    /// End what an earlier change of the zone `id` left, before a freeze, a thaw or a checkpoint of it.
    ///
    /// # Errors
    ///
    /// The change that is not at its end. Nothing is recorded for the command then, so the same one
    /// goes through later. A write that is in its run owes nothing yet.
    pub(in crate::command) fn settle_for_files(&self, id: &ZoneId) -> Result<(), CommandError> {
        self.end_again();
        match self.settle_open(id) {
            // Its records, its journal and its row have no part in that change.
            _ if self.unsettled().is_key_alone(id) => {}
            Err(End::Waits(why)) => return Err(self.still_owes(id, &why)),
            // The row of a version can end while its file still waits for its name. The entry of the
            // freeze would take the place of that work.
            Ok(()) if self.unsettled().of(id).is_some() => {
                let why = "the file of its last version waits for its name";
                return Err(self.still_owes(id, why));
            }
            Ok(()) => {}
            // A zone that stopped has a refusal of its own.
            Err(End::Refused(why)) if self.unsettled().of(id).is_some() => {
                return Err(self.still_owes(id, &why.to_string()));
            }
            Err(End::Refused(_)) => {}
        }
        // An update in a run puts the zone in doubt too. The freeze waits for it, or finds it still
        // there in its last turn. The end of another write that the ledger did not take counts beside
        // that run.
        let is_late = self.unsettled().late_of(id).is_some();
        if !is_late && (!self.is_in_doubt(id) || self.unsettled().has_run(id)) {
            return Ok(());
        }
        // No later turn ends an update of a held zone that a start left.
        let waits = match self.is_held(id) {
            true => self.waiting_command(id, None)?,
            false => None,
        };
        let why = "the ledger did not take the end of its last update";
        Err(self.still_owes(id, waits.as_deref().unwrap_or(why)))
    }

    /// End what an earlier write of `zone` left, before a checkpoint of it by hand or by the timer.
    ///
    /// # Errors
    ///
    /// As [`Self::settle_for_files`], and for a signed or a held zone as
    /// [`Self::no_unfinished_command`].
    pub(in crate::command) fn settle_for_checkpoint(
        &self,
        zone: &ZoneId,
    ) -> Result<(), CommandError> {
        self.settle_for_files(zone)?;
        match self.signing_bar(zone) {
            Some(_) => self.no_unfinished_command(zone),
            None => Ok(()),
        }
    }

    /// Refuse a freeze, a thaw or a checkpoint of `zone` while the ledger holds an unfinished command
    /// of a revision, or of the zone: a start settles it first, and a frame before it can append
    /// against a revision that the recovery replaces.
    ///
    /// # Errors
    ///
    /// The refusal, or an error of the ledger. For a zone that is signed or held it is no
    /// [`CommandError::Invalid`], so no key keeps it: such a command can be a freeze whose frame was
    /// taken back, and the same request goes through once the command ended.
    pub(in crate::command) fn no_unfinished_command(
        &self,
        zone: &ZoneId,
    ) -> Result<(), CommandError> {
        let Some(command) = self.waiting_row(zone, None)? else {
            return Ok(());
        };
        let words = || self.waiting_words(zone, &command);
        if self.signing_bar(zone).is_none() {
            return Err(refused(self, zone, &words()));
        }
        Err(match self.is_held(zone) {
            true => self.still_owes(zone, &words()),
            false => CommandError::NotSettled {
                command: command.id,
            },
        })
    }

    /// Append the freeze that `command` makes at `serial` to `journal`, the one of the zone `id`.
    ///
    /// # Errors
    ///
    /// [`Append::Io`] where the disk can have the frame: the zone owes its end then. For each other
    /// error the frame is not there.
    pub(in crate::command) fn append_freeze(
        &self,
        id: &ZoneId,
        journal: OpenJournal,
        (command, serial, now): (&CommandId, Serial, i64),
    ) -> Result<(JournalPlace, [u8; 32]), Append> {
        let work = Arc::new(FreezeWork {
            command: command.clone(),
            journal: Mutex::new(Written::of(journal)),
        });
        // It stands before the write, so no way out of the write loses it, a panic neither.
        self.owe(id, Some(Open::Freeze(Arc::clone(&work))));
        let mut written = work.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let appended = (written.journal).append_freeze(command, serial, now, false);
        super::write::hooks::after(super::write::hooks::Step::Append);
        let ended = match appended {
            Err(Append::Io { stage, reason }) => match written.take_back() {
                Ok(()) => Err(Append::Refused(reason)),
                Err(later) => {
                    let reason = format!("{reason}. {later}");
                    return Err(Append::Io { stage, reason });
                }
            },
            ended => ended,
        };
        self.owe(id, None);
        ended
    }

    /// Try again to take back the freeze that the zone `id` owes.
    pub(super) fn settle_freeze(&self, id: &ZoneId, work: &FreezeWork) -> Result<(), End> {
        let mut written = work.journal.lock().unwrap_or_else(PoisonError::into_inner);
        written.take_back().map_err(End::Waits)?;
        self.owe(id, None);
        self.ends_unwritten(&work.command, TAKEN_BACK);
        tracing::info!(
            zone = id.as_str(),
            command = work.command.as_str(),
            "a freeze whose write failed is not on the disk, so the zone is not frozen"
        );
        Ok(())
    }
}
