//! The landing of a change of records of a zone that this server signs. The write itself is the one of
//! an update (`signing/write.rs`). Here are the rows of the change, and its answer.

use std::cell::Cell;

use tadoru_core::{CommandId, UnixSeconds};

use super::super::record_change::RecordSubmission;
use super::super::updates::{Before, Bound, Held, Served, command_digest};
use super::settle::{Settled, Settling, owed_answer, settled_answer};
use super::{ROOM_RETRY, RecordChangeAnswer, Refusal, request_of};
use crate::command::Locked;
use crate::command::signing::turn::Turn;
use crate::command::signing::write::{Client, Ends, NotWritten, Prepared, SignedWrite};
use crate::command::zone_files::room::Carried;

/// The rows of a change of records of a signed zone, for the turn that ends it.
pub(in crate::command) struct RecordsEnd {
    key: state::RecordKey,
    command: CommandId,
    before: Before,
    outcomes: state::RecordOutcomes,
}

impl RecordsEnd {
    pub(in crate::command) fn command(&self) -> &CommandId {
        &self.command
    }

    fn settling<'a>(&'a self, zone: &'a zone::ZoneId) -> Settling<'a> {
        Settling::new(self.key, &self.command, zone, self.before)
    }
}

/// A change of records of a signed zone that acts, after each check that needs no signature.
pub(super) struct SignedRecords<'a> {
    pub(super) submission: &'a RecordSubmission,
    pub(super) limits: &'a state::RecordLimits,
    pub(super) bases: &'a state::JournalBases,
    pub(super) outcomes: state::RecordOutcomes,
    pub(super) published: &'a settings::live::Snapshot,
    pub(super) before: &'a zone::Zone,
    pub(super) applied: zone::Applied,
    pub(super) scheme: zone::SerialScheme,
    pub(super) journal: Bound,
    pub(super) held: Held,
    pub(super) carried: Carried,
    pub(super) now: i64,
}

/// The words of a zone that gets no new version now, for `why`.
pub(super) fn no_version(id: &zone::ZoneId, why: &str) -> String {
    format!(
        "zone {id} gets no new signed version now, so the change is not in the zone, and nothing is \
         kept: {why}. Send it again with the same key"
    )
}

impl Locked<'_> {
    /// Land `write` and give its answer, or the refusal that its key keeps. The pending row comes
    /// after the version is prepared and before the frame, so a refusal of the clock, the keys or
    /// the room writes no row. The answer and the row have the serial that the clients get.
    pub(super) fn land_signed(
        &self,
        live: &settings::live::Live,
        turn: &Turn<'_>,
        write: SignedRecords<'_>,
    ) -> Result<RecordChangeAnswer, Refusal> {
        let SignedRecords {
            submission, now, ..
        } = write;
        let (id, key) = (submission.change().zone(), submission.key());
        let revision = write.published.revision.value();
        let internal = |detail: &str| RecordChangeAnswer::Internal {
            rule: "internal",
            detail: detail.to_owned(),
        };
        // The version names the command, so its id comes before its row.
        let drawn: [u8; 16] = rand::random();
        let Some(command) = key.command(drawn) else {
            return Ok(internal("the id of the change does not build"));
        };
        // What stopped the start of the row, and the journal before the frame of a row that stands.
        let not_begun = Cell::new(None);
        let row = Cell::new(None);
        let place = |before: Before| before.intended().and_then(state::RecordPlace::new);
        let too_high = "the journal is at the highest sequence that the ledger keeps";
        let ends = |prepared: Prepared| {
            if place(prepared.before).is_none() {
                not_begun.set(Some(internal(too_high)));
                return None;
            }
            Some(Ends::Records(Box::new(RecordsEnd {
                key,
                command: command.clone(),
                before: prepared.before,
                outcomes: write.outcomes.clone().at_serial(prepared.serial),
            })))
        };
        let begin = |ends: &Ends| {
            let Ends::Records(end) = ends else {
                return false;
            };
            let Some(place) = place(end.before) else {
                return false;
            };
            let summary = submission.change().summary();
            let request = request_of(submission, revision, &summary);
            let started = self.control.start_record_change_as(
                &request,
                write.limits,
                write.bases,
                UnixSeconds::new(now),
                drawn,
                |_| state::RecordStart::Pending {
                    place,
                    outcomes: end.outcomes.clone(),
                },
            );
            match started {
                Ok(state::RecordStarted::New(_)) => {
                    row.set(Some(end.before));
                    return true;
                }
                Ok(started) => not_begun.set(Some(self.start_answer(started, submission))),
                Err(error) => not_begun.set(Some(self.locked_ledger(&error))),
            }
            false
        };
        let signed = SignedWrite {
            command: &command,
            digest: command_digest(&command),
            ends: &ends,
            begin: &begin,
            through: None,
            published: write.published,
            before: write.before,
            source: write.applied.zone,
            change: write.applied.change,
            scheme: write.scheme,
            asked: None,
            journal: write.journal,
            held: write.held,
            carried: write.carried,
            now,
        };
        let why = match self.write_signed(live, turn, signed, Client::OF_THE_SERVER) {
            Ok(wrote) => {
                return Ok(match wrote.records {
                    Some(settled) => settled_answer(settled, submission, &command),
                    None => internal("the end of the change went to no row of it"),
                });
            }
            Err(why) => why,
        };
        if let NotWritten::Unknown(reason) | NotWritten::Failed(reason) = &why {
            tracing::error!(
                command = command.as_str(),
                zone = id.as_str(),
                reason,
                "the result of a change of records is not known"
            );
            return Ok(owed_answer(&command));
        }
        // A row that stands ends as `failed`, because the journal took nothing of its change.
        if let Some(before) = row.take() {
            let reason = match why {
                NotWritten::Later(reason) => reason,
                other => format!("{other:?}"),
            };
            tracing::error!(
                command = command.as_str(),
                zone = id.as_str(),
                reason,
                "the journal did not take a change of records after its row"
            );
            let of = Settling::new(key, &command, id, before);
            return Ok(match self.refuse_append(&of, &reason, now) {
                Ok(settled) => settled_answer(settled, submission, &command),
                Err(answer) => answer,
            });
        }
        match why {
            NotWritten::Broken(reason) | NotWritten::Serial(reason) => {
                Err(Refusal::of_the_zone("broken", reason))
            }
            NotWritten::Large(reason) => Err(Refusal::of_the_zone("too-large", reason)),
            NotWritten::CrossFile(reason) => Err(Refusal::of_the_zone("cross-file", reason)),
            NotWritten::Full(detail) => Ok(RecordChangeAnswer::Again {
                status: 503,
                rule: None,
                detail,
                retry_after: Some(ROOM_RETRY),
                command: None,
            }),
            NotWritten::Later(reason) => Ok(RecordChangeAnswer::again(no_version(id, &reason))),
            NotWritten::NotBegun
            | NotWritten::Declined
            | NotWritten::Unknown(_)
            | NotWritten::Failed(_) => Ok(not_begun
                .take()
                .unwrap_or_else(|| internal("the change has no row and no answer"))),
        }
    }

    /// Settle the rows of `end`, whose change the zone `id` serves as `served`.
    pub(in crate::command) fn settle_records(
        &self,
        id: &zone::ZoneId,
        end: &RecordsEnd,
        served: Served,
        now: i64,
    ) -> Settled {
        self.settle_served(&end.settling(id), served, &end.outcomes, now)
    }

    /// Settle the rows of `end` as `failed` for `reason`: its frame is not in the journal of the
    /// zone `id`. A result that the ledger does not take is what the zone owes.
    pub(in crate::command) fn refuse_records(
        &self,
        id: &zone::ZoneId,
        end: &RecordsEnd,
        reason: &str,
        now: i64,
    ) {
        // The work stands before its row, so a stop between the two leaves nothing to end.
        let row = self.control.record_change_of(&end.key);
        if row.is_ok_and(|row| row.is_none_or(|row| row.command() != &end.command)) {
            return;
        }
        // No answer goes out, and a refusal that does not build stopped the zone.
        let _ = self.refuse_append(&end.settling(id), reason, now);
    }
}
