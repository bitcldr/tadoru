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
use crate::command::{CommandError, Locked};

/// Why a freeze whose frame was taken back is `failed`.
const TAKEN_BACK: &str = "the disk failed at the write of the freeze, so the zone is not frozen";

impl Locked<'_> {
    /// End what an earlier change of the zone `id` left, before a freeze of it.
    ///
    /// # Errors
    ///
    /// The change that is not at its end. Nothing is recorded for the freeze then, so the same one
    /// goes through later.
    pub(in crate::command) fn settle_for_freeze(&self, id: &ZoneId) -> Result<(), CommandError> {
        self.end_again();
        // A zone that stopped has a refusal of its own.
        if let Err(End::Waits(why)) = self.settle_open(id) {
            return Err(self.still_owes(id, &why));
        }
        match self.is_in_doubt(id) {
            true => Err(self.still_owes(id, "the ledger did not take the end of its last update")),
            false => Ok(()),
        }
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
