//! The writes of an expiry sweep: the row of
//! the ledger, the first journal of a zone that has none, the row of the serial witness, the
//! append, the publish and the finish of the ledger.
//!
//! The row of the witness is the last write before the append, as for every writer of a journal
//! that serves at once. A crash before the row of the ledger leaves nothing. A crash after it and
//! before the append leaves the row at `received` with no frame, which the next start fails, and
//! where the row of the witness is written, the zone behind it, which the serve gate moves past. A
//! crash after the append leaves a frame that the next start replays and finishes the row from.

use dns_proto::Serial;
use tadoru_core::UnixSeconds;
use tadoru_core::{CommandId, CommandState};

use super::super::hooks;
use super::super::updates::{Append, Bound, Head};
use super::{ExpiryOutcome, SweepCrash, SweepFinished, SweepRecorded};
use crate::command::witness::Written;
use crate::command::{Command, ConfigManager};

/// The outcome of a sweep that a test stopped for `reason` after its row of the ledger.
fn crashed(reason: String) -> ExpiryOutcome {
    ExpiryOutcome::Failed {
        reason,
        recorded: SweepRecorded::Received,
    }
}

/// What the writes of one sweep take, all decided under the locks before the row.
pub(super) struct Sweep<'a> {
    pub(super) live: &'a settings::live::Live,
    pub(super) id: &'a zone::ZoneId,
    pub(super) command: &'a Command,
    pub(super) change: &'a zone::Change,
    pub(super) written: &'a Written,
    /// The serial of the zone before and after.
    pub(super) serials: (Serial, Serial),
    pub(super) bound: Bound,
    pub(super) revision: u64,
    pub(super) zones: zone::Zones,
    pub(super) carried: crate::command::zone_files::room::Carried,
    pub(super) emptied: crate::command::witness::lists::EmptiedLists,
    pub(super) now: i64,
}

impl crate::command::Locked<'_> {
    /// The writes of `sweep`, which removes `removed` records and leaves `left` and `bound`.
    pub(super) fn write_sweep(
        &self,
        sweep: Sweep<'_>,
        (removed, left, bound): (usize, usize, usize),
    ) -> ExpiryOutcome {
        let Sweep {
            live,
            id,
            command,
            change,
            written,
            serials: (from, to),
            bound: journal_bound,
            revision,
            zones,
            carried,
            emptied,
            now,
        } = sweep;
        hooks::sweep::before_row();
        if let Some(reason) = hooks::sweep::crash_after(SweepCrash::Change) {
            return ExpiryOutcome::Failed {
                reason,
                recorded: SweepRecorded::Nothing,
            };
        }
        let summary = crate::command::summarize(&command.payload);
        let record = || {
            hooks::sweep::record_fails()?;
            self.control.record_without_revision(
                &command.id,
                &command.origin,
                &command.acting,
                &summary,
                &[id.as_str()],
                UnixSeconds::new(now),
            )
        };
        let recorded = record();
        match recorded {
            Ok(state::Outcome::Recorded(())) => {}
            Ok(state::Outcome::AlreadyRecorded(_)) => {
                return ExpiryOutcome::Failed {
                    reason: format!("the id {} of the sweep is recorded already", command.id),
                    recorded: SweepRecorded::Nothing,
                };
            }
            Err(error) => {
                return ExpiryOutcome::Failed {
                    reason: error.to_string(),
                    recorded: SweepRecorded::Nothing,
                };
            }
        }
        if let Some(reason) = hooks::sweep::crash_after(SweepCrash::Ledger) {
            return crashed(reason);
        }
        // Every failure from here to the append sets the row `failed` with its reason, where the
        // ledger takes it.
        let settled = |reason: String| ExpiryOutcome::Failed {
            recorded: self.settle_failed(&command.id, &reason, now),
            reason,
        };
        // A zone with no journal gets its first one after the row of the ledger.
        let mut journal = match journal_bound {
            Bound::Journal(journal) => journal,
            Bound::None => match self.made_journal(id, revision) {
                Ok(journal) => journal,
                Err(failure) => return settled(failure.to_string()),
            },
        };
        // The row of the witness, the last write before the append. A
        // failure writes no frame, and the reload of the witness says which row stands.
        if let Written::Row { row, .. } = written
            && let Err(error) = self.write_writer_row(id, row)
        {
            return settled(format!(
                "the serial witness of zone {id} could not be written, so the sweep removed \
                 nothing, and the zone keeps serial {from}: {error}"
            ));
        }
        if let Some(reason) = hooks::sweep::crash_after(SweepCrash::Row) {
            return crashed(reason);
        }
        let before = journal.place();
        let Some(sequence) = before.sequence.checked_add(1) else {
            return settled(String::from(
                "the journal is at the highest sequence there is",
            ));
        };
        let intended = state::JournalPlace {
            journal: before.journal,
            sequence,
        };
        let digest = super::super::updates::command_digest(&command.id);
        let mut append = || {
            hooks::sweep::append_refused()?;
            journal.append_change_at(intended, digest, (from, to), now, change)
        };
        let (place, history) = match append() {
            Ok(appended) => appended,
            // A write to the disk that failed can leave the frame whole or not at all. The
            // zone takes no writer in this process, and the row waits at `received` for the
            // next start, which decides it by the journal.
            Err(Append::Io { reason, .. }) => {
                self.set_head(id, Head::Unsettled { known: before });
                return ExpiryOutcome::Failed {
                    reason,
                    recorded: SweepRecorded::Received,
                };
            }
            Err(Append::Refused(reason)) => return settled(reason),
        };
        if let Some(reason) = hooks::sweep::crash_after(SweepCrash::Append) {
            return crashed(reason);
        }
        self.serve_append(
            live,
            id,
            zones,
            (&journal, revision),
            (place, history),
            carried,
            None,
        );
        emptied.log(*self);
        if let Written::Row {
            moved: Some(moved), ..
        } = written
        {
            crate::command::witness::log_moved(id, moved, to);
        }
        hooks::sweep::after_publish();
        if let Some(reason) = hooks::sweep::crash_after(SweepCrash::Publish) {
            return crashed(reason);
        }
        let finished = self.finish_sweep(command, place, now);
        tracing::info!(
            zone = %id,
            command = %command.id,
            removed,
            from = from.value(),
            to = to.value(),
            left,
            bound,
            "removed the records of a zone at their expiry time"
        );
        ExpiryOutcome::Removed {
            removed,
            from,
            to,
            left,
            bound,
            finished,
        }
    }
}

impl ConfigManager {
    /// Set the row of sweep `id` `failed` with `reason`. `SweepRecorded::Received` where the ledger
    /// does not say that it took.
    fn settle_failed(&self, id: &CommandId, reason: &str, now: i64) -> SweepRecorded {
        let settle = || {
            hooks::sweep::settle_fails()?;
            self.control.set_state(
                id,
                CommandState::Failed,
                Some(reason),
                UnixSeconds::new(now),
            )
        };
        let settled = settle();
        match settled {
            Ok(()) => SweepRecorded::Failed,
            Err(error) => {
                tracing::warn!(command = %id, %error, "a failed expiry sweep stays at received, and the next start settles it");
                SweepRecorded::Received
            }
        }
    }

    /// The finish of the row of a sweep that is served at `place`, tried twice, and else the place
    /// alone, as for an update.
    fn finish_sweep(
        &self,
        command: &Command,
        place: state::JournalPlace,
        now: i64,
    ) -> SweepFinished {
        let fails = hooks::sweep::finish_fails();
        let finish = || {
            hooks::sweep::finish_refused(fails)?;
            self.control.finish_in_journals(
                &command.id,
                CommandState::Activated,
                None,
                UnixSeconds::new(now),
                &[place],
            )
        };
        let Err(error) = finish().or_else(|_| finish()) else {
            return SweepFinished::Activated;
        };
        let record_highest = || {
            hooks::sweep::place_refused(fails)?;
            self.control.record_highest(place)
        };
        let highest = record_highest();
        match highest {
            Ok(()) => {
                tracing::warn!(command = %command.id, %error, "an expiry sweep is served, and the ledger took its place alone, so the next start finishes its outcome");
                SweepFinished::Received
            }
            Err(witness) => {
                tracing::error!(command = %command.id, %error, %witness, "an expiry sweep is served, and the ledger holds no witness of it");
                SweepFinished::Unwitnessed
            }
        }
    }
}
