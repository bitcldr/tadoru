//! The write of a `SerialMove`: the plan, the row of
//! the ledger, the first journal of a zone that has none, the encode of the group, its append, the
//! row of the witness, the publish, and the finish of the ledger.
//!
//! The group goes into the journal before the row of the witness, and the zone stays stopped from
//! before the move until its publish. So no answer ever names a serial of the move before a row
//! covers it. A crash before the row leaves the source ahead of the row, and the next start judges
//! what the disk holds against the row as it was, and covers it before it serves.

use dns_proto::Serial;
use tadoru_core::UnixSeconds;
use tadoru_core::{ChangeOrigin, CommandId, CommandState};
use zone::{MovePlan, MoveReason};

use super::super::super::{Command, ConfigManager, Payload};
use super::super::gate::{count_move, reason_word, served_row};
use super::MoveOutcome;
use crate::command::applying::Applying;
use crate::command::journal::updates::{Append, Bound, Head, Writing};

/// The step of a move after which a test makes the process crash.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum MoveCrash {
    /// The row of the ledger, before the first journal and the append.
    Ledger,
    /// The append, before the row of the witness.
    Append,
    /// The row of the witness, before the publish.
    Row,
    /// The publish, before the finish of the ledger.
    Publish,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to stop the next move of this thread after a step, as a crash there does.
    pub(in crate::command) static CRASH: std::cell::Cell<Option<MoveCrash>> =
        const { std::cell::Cell::new(None) };
}

/// Whether a test stops the move after `step`. The crash is spent.
#[cfg(test)]
fn crashes_after(step: MoveCrash) -> bool {
    CRASH.with(|crash| match crash.get() {
        Some(at) if at == step => {
            crash.set(None);
            true
        }
        _ => false,
    })
}

/// The outcome of a move that a test crashed.
#[cfg(test)]
fn crashed() -> MoveOutcome {
    MoveOutcome::Failed(String::from("a test crashes the move"))
}

/// A new id of a move: `witness:` and 128 random bits in hex.
fn move_id() -> CommandId {
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    CommandId::new(format!("witness:{hex}")).unwrap_or_else(|| {
        // Forty characters, never empty and under the limit, so this cannot run. It is here
        // because the workspace lints deny `expect` outside tests.
        unreachable!("the id of a move is 40 characters")
    })
}

impl ConfigManager {
    /// The write of the move of zone `id` from `candidate` to `to`, for `reason`, against the
    /// row `row`, at `now` for the ledger and `at` for the row and the frames.
    pub(super) fn write_move(
        &self,
        (applying, live): (&Applying<'_>, &settings::live::Live),
        id: &zone::ZoneId,
        (candidate, to, reason): (&zone::Zone, Serial, MoveReason),
        (row, now, at): (Option<&state::WitnessRow>, i64, i64),
    ) -> MoveOutcome {
        let from = candidate.soa().serial;
        let Some(plan) = MovePlan::new(from, to) else {
            return self.refused(id, "the move names its own candidate");
        };
        let published = live.snapshot();
        let revision = published.revision;
        let bound = match self.bound(id, revision.value()) {
            Ok(bound) => bound,
            Err(failure) => return applying.locked().lasting(id, &failure.to_string()),
        };
        // The held zones of the checks replay as for any writer: the stop of the wait of the zone
        // is the move's own.
        let held = match self.held_replays(applying, Writing::SerialMove, id) {
            Ok(held) => held,
            Err(failure) => return self.refused(id, &failure.to_string()),
        };
        let command = Command {
            id: move_id(),
            origin: ChangeOrigin::Witness {
                zone: id.as_str().to_owned(),
            },
            revision: None,
            payload: Payload::SerialMove { zone: id.clone() },
        };
        let summary = super::super::super::summarize(&command.payload);
        match self.control.record_without_revision(
            &command.id,
            &command.origin,
            &summary,
            &[id.as_str()],
            UnixSeconds::new(now),
        ) {
            Ok(state::Outcome::Recorded(())) => {}
            Ok(state::Outcome::AlreadyRecorded(_)) => {
                return self.failed(id, "the id of the move is recorded already");
            }
            Err(error) => return self.failed(id, &error.to_string()),
        }
        #[cfg(test)]
        if crashes_after(MoveCrash::Ledger) {
            return crashed();
        }
        let settle = |reason: &str| {
            let _ = self.control.set_state(
                &command.id,
                CommandState::Failed,
                Some(reason),
                UnixSeconds::new(now),
            );
        };
        // A zone with no journal gets its first one after the row of the ledger.
        let mut journal = match bound {
            Bound::Journal(journal) => journal,
            Bound::None => match self.made_journal(id, revision.value()) {
                Ok(journal) => journal,
                Err(failure) => {
                    settle(&failure.to_string());
                    return self.failed(id, &failure.to_string());
                }
            },
        };
        let steps = candidate.serial_steps(&plan);
        let digest = crate::command::journal::updates::command_digest(&command.id);
        // Every frame of the group is checked and encoded before anything of it is written.
        let (transactions, encoded) = match journal.encode_steps(digest, &steps, at) {
            Ok(group) => group,
            Err(Append::Refused(reason) | Append::Io { reason, .. }) => {
                settle(&reason);
                return applying
                    .locked()
                    .lasting(id, &format!("the journal does not take the move: {reason}"));
            }
        };
        let moved = match transactions
            .iter()
            .try_fold(candidate.clone(), |zone, transaction| {
                zone.replay(transaction)
            }) {
            Ok(moved) => moved,
            Err(error) => {
                settle(&error.to_string());
                return self.refused(id, &error.to_string());
            }
        };
        let zones = match self.set_with(&published, held, moved.clone()) {
            Ok(zones) => zones,
            Err(failure) => {
                settle(&failure.to_string());
                return self.refused(id, &failure.to_string());
            }
        };
        // The list of the zone starts empty at N, so no difference starts at, ends at or crosses
        // a middle serial. Every other zone keeps its list.
        let fresh = super::super::lists::PublishedAs::Fresh {
            id,
            fresh: zone::Fresh::Move,
        };
        let (zones, emptied) = applying.locked().listed(zones, fresh);
        // The room counts the change from C to N, which the steps make together.
        let mut change = zone::Change::default();
        change.removed = steps
            .first()
            .map(|step| step.change.removed.clone())
            .unwrap_or_default();
        change.added = steps
            .last()
            .map(|step| step.change.added.clone())
            .unwrap_or_default();
        let carried =
            match applying
                .locked()
                .room_after(id, (candidate, &moved), &change, &published)
            {
                Ok((carried, None)) => carried,
                Ok((_, Some(no_room))) => {
                    let reason = match no_room {
                        super::super::super::zone_files::room::NoRoom::File(reason)
                        | super::super::super::zone_files::room::NoRoom::Set { reason, .. } => {
                            reason
                        }
                    };
                    settle(&reason);
                    return self.refused(id, &reason);
                }
                Err(failure) => {
                    settle(&failure.to_string());
                    return self.refused(id, &failure.to_string());
                }
            };
        // The source first, then the row of the witness, with the zone stopped through both.
        let (places, history) = match journal.append_steps(&transactions, encoded) {
            Ok(appended) => appended,
            Err(Append::Io { reason, .. }) => {
                if let Some(place) = transactions.first().map(|first| state::JournalPlace {
                    journal: journal.place().journal,
                    sequence: first.sequence.saturating_sub(1),
                }) {
                    self.set_head(id, Head::Unsettled { known: place });
                }
                return applying
                    .locked()
                    .lasting(id, &format!("the append of the move failed: {reason}"));
            }
            Err(Append::Refused(reason)) => {
                settle(&reason);
                return applying
                    .locked()
                    .lasting(id, &format!("the journal does not take the move: {reason}"));
            }
        };
        let Some(last) = places.last().copied() else {
            return self.failed(id, "the move appended no step");
        };
        #[cfg(test)]
        if crashes_after(MoveCrash::Append) {
            return crashed();
        }
        // A row that fails now leaves the source ahead of the row. The zone stops until the
        // process ends, with its head at the append, and the next start covers it before it
        // serves. The command stays at `received`, and the recovery of that start takes
        // it from the journal.
        let written = served_row(&moved, row, at);
        if let Err(error) = self.write_row(&written) {
            self.set_head(id, Head::Unsettled { known: last });
            return applying.locked().lasting(
                id,
                &format!(
                    "the write of the serial witness failed after the append of the move, and the \
                     next start covers the move before the zone serves: {error}"
                ),
            );
        }
        #[cfg(test)]
        if crashes_after(MoveCrash::Row) {
            return crashed();
        }
        self.drop_wait(id);
        applying.locked().serve_append(
            live,
            id,
            zones,
            (&journal, revision.value()),
            (last, history),
            carried,
            Some(candidate),
        );
        // The lists that started empty, now that the zones that hold them serve.
        emptied.log(applying.locked());
        #[cfg(test)]
        if crashes_after(MoveCrash::Publish) {
            return crashed();
        }
        let finished = || {
            self.control.finish_in_journals(
                &command.id,
                CommandState::Activated,
                None,
                UnixSeconds::new(now),
                &places,
            )
        };
        if let Err(error) = finished().or_else(|_| finished()) {
            // The row stays at `received`, and the recovery of the next start finishes it from the
            // journal by the id of the command, as for an update.
            let witness = self.control.record_highest(last);
            tracing::warn!(zone = %id, %error, ?witness, "a move of a serial is served, and the ledger did not take its outcome");
        }
        tracing::warn!(
            zone = %id,
            apex = %candidate.apex(),
            from = from.value(),
            to = moved.soa().serial.value(),
            witness = row.map_or(from, |row| row.serial).value(),
            reason = reason_word(reason),
            steps = places.len(),
            "moved the serial of a zone past the serial it served"
        );
        count_move(reason);
        MoveOutcome::Moved {
            from,
            to: moved.soa().serial,
            steps: places.len(),
        }
    }
}
