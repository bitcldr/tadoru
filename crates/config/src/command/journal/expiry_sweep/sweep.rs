//! The sweep of one zone: the checks before the
//! row of the ledger, under the lock of the applier and then of the zone clock, and the outcome of
//! a sweep that writes nothing. The writes are in `write.rs`.

use std::cell::Cell;
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use tadoru_core::{ChangeOrigin, CommandId};

use super::super::hooks;
use super::super::record_submit::Barrier;
use super::super::updates::{Bound, Head, Writing};
use super::write;
use super::{ClockBlock, ExpiryOutcome, PassedOver, SweepCheck, SweepRecorded};
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::signing::turn::{FirstTime, Held, InRuns, NoPass, NotRun, Turn, Waiter};
use crate::command::{Command, CommandError, ConfigManager, Payload, Shut};
use zone_store::zone_clock::{Blocked, Limit, SharedClock};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// A new id of a sweep: `expiry:` and 128 random bits in hex.
fn sweep_id() -> CommandId {
    if let Some(id) = hooks::sweep::next_id() {
        return id;
    }
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    CommandId::new(format!("expiry:{hex}")).unwrap_or_else(|| {
        // Thirty-nine characters, never empty and under the limit, so this cannot run. It is here
        // because the workspace lints deny `expect` outside tests.
        unreachable!("the id of a sweep is 39 characters")
    })
}

/// `through` as an expiry time: whole seconds since 1970, rounded down, and the last time that a
/// mark holds past it. `None` for a time before 1970-01-01T00:00:01Z, which no record is due at.
fn limit_of(through: SystemTime) -> Option<zone::Expiry> {
    let seconds = through
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    zone::Expiry::new(seconds.min(zone::Expiry::MAX))
}

/// The records that a change of a sweep removes: the served records but the SOA, which it removes
/// and adds with its new serial, and the records turned off.
fn removed_by(change: &zone::Change) -> usize {
    let served = change
        .removed
        .iter()
        .filter(|record| record.record_type() != dns_proto::RecordType::SOA)
        .count();
    served.saturating_add(change.off_removed.len())
}

impl ZonesHandle<'_> {
    /// Sweep zone `id` once: remove each record whose expiry time is at or before the limit that
    /// `clock` gives, within the bound of one sweep, as one transaction of its journal. `now` is
    /// the time of the ledger and of the frame. The serial counts by the scheme of the zone at the
    /// wall clock of this process, read once under the lock, and from the row of the witness.
    pub fn submit_record_expiry(
        self,
        id: &zone::ZoneId,
        clock: &SharedClock,
        now: UnixSeconds,
    ) -> ExpiryOutcome {
        let first = First::default();
        let swept =
            (self.manager).write_in_turns(Waiter::COMMAND, &InRuns::default(), |held, turn| {
                (self.manager).sweep_held((held, turn), id, clock, (now, &first))
            });
        swept.unwrap_or_else(|error| match error {
            NotRun::NoPass(NoPass::Stopping) => failed(CommandError::Stopping.to_string()),
            error => ExpiryOutcome::Deferred {
                reason: error.to_string(),
            },
        })
    }
}

/// What the first turn of a sweep of a signed zone read. Another limit or time gives other records or
/// another serial, and then no run fits.
#[derive(Default)]
struct First {
    limit: Cell<Option<Limit>>,
    serial_at: FirstTime,
}

impl ConfigManager {
    /// One turn of [`ZonesHandle::submit_record_expiry`].
    fn sweep_held<'m>(
        &'m self,
        (held, turn): (Held<'m>, &Turn<'_>),
        id: &zone::ZoneId,
        clock: &SharedClock,
        (now, first): (UnixSeconds, &First),
    ) -> ExpiryOutcome {
        let applying = match self.hold_by(held, Purpose::Write) {
            Ok(applying) => applying,
            Err(shut @ Shut::NotSettled { .. }) => {
                return ExpiryOutcome::Deferred {
                    reason: crate::command::CommandError::from(shut).to_string(),
                };
            }
            Err(closed @ Shut::Stopping) => {
                return ExpiryOutcome::Failed {
                    reason: crate::command::CommandError::from(closed).to_string(),
                    recorded: SweepRecorded::Nothing,
                };
            }
        };
        // The owed result first, as every writer of a journal.
        match applying.locked().write_barrier(id, &|| self.wall_now()) {
            Barrier::Open => {}
            Barrier::Owed { .. } => return ExpiryOutcome::Passed(PassedOver::Received),
            Barrier::Stopped { .. } => return ExpiryOutcome::Passed(PassedOver::Stopped),
            Barrier::Waits { reason } => return ExpiryOutcome::Deferred { reason },
            // A secondary takes no `record_expiry`, so it turns no expiry time on.
            Barrier::Kind { .. } => return ExpiryOutcome::Passed(PassedOver::ExpiryOff),
        }
        // A command of the zone that waits at `received`, which no result owes: a sweep or an
        // update whose finish did not take, which the next start settles. A ledger that cannot say
        // holds the zone too.
        if self.waiting_names(id) {
            return ExpiryOutcome::Passed(PassedOver::Received);
        }
        if let Some(unswept) = self.unswept(id) {
            return unswept;
        }
        // A missing journal that is not lost is made again before anything is judged, as every
        // writer makes it before its row, and the repair can stop the zone, so the state again.
        if let Err(failure) = self.remake_missing(&applying, Writing::RecordExpiry, id) {
            return failed(failure.to_string());
        }
        if let Some(unswept) = self.unswept(id) {
            return unswept;
        }
        let replays = match self.held_replays(&applying, Writing::RecordExpiry, id) {
            Ok(held) => held,
            Err(failure) => return failed(failure.to_string()),
        };
        let sweep = |limit| match limit {
            Ok(limit) => {
                applying
                    .locked()
                    .sweep_at(turn, id, replays, &limit, (now.value(), first))
            }
            Err(Blocked::Gate(gate)) => ExpiryOutcome::Blocked(ClockBlock::Gate(gate)),
            Err(Blocked::Held(end)) => ExpiryOutcome::Blocked(ClockBlock::Held(end)),
            Err(Blocked::Unsampled) => ExpiryOutcome::Blocked(ClockBlock::Unsampled),
        };
        // The write of a signed zone asks the same clock for the time of its signatures, and again
        // right before its frame, so the clock is free there. A clock that went back since the limit
        // refuses it.
        let swept = match self.signing_bar(id) {
            None => clock.with_limit(sweep),
            // The last look asks for a limit that covers the one of the first turn.
            Some(_) => match first.limit.get() {
                Some(limit) => Ok(sweep(Ok(limit))),
                None => (clock.with_limit(|limit| limit))
                    .inspect(|limit| first.limit.set(limit.ok()))
                    .map(sweep),
            },
        };
        let outcome = match swept {
            Ok(outcome) => outcome,
            Err(gone) => return ExpiryOutcome::Blocked(ClockBlock::Gone(gone)),
        };
        drop(applying);
        outcome
    }
}

impl ConfigManager {
    /// The outcome of zone `id` where the sweep passes over its state, in its order of checks, or
    /// fails because the record of the revision does not read, or `None` where it can sweep.
    fn unswept(&self, id: &zone::ZoneId) -> Option<ExpiryOutcome> {
        let Some(published) = self.live.as_ref().map(|live| live.snapshot()) else {
            return Some(ExpiryOutcome::Passed(PassedOver::NotHeld));
        };
        if published.revision == settings::live::Live::NOTHING_PUBLISHED {
            return Some(ExpiryOutcome::Passed(PassedOver::NotHeld));
        }
        let Some(zone) = published
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        else {
            return Some(ExpiryOutcome::Passed(PassedOver::NotHeld));
        };
        if !zone.enabled() {
            return Some(ExpiryOutcome::Passed(PassedOver::Off));
        }
        if zone.stopped().is_some() {
            return Some(ExpiryOutcome::Passed(PassedOver::Stopped));
        }
        if zone.frozen().is_some() {
            return Some(ExpiryOutcome::Passed(PassedOver::Frozen));
        }
        if !zone.record_expiry() {
            return Some(ExpiryOutcome::Passed(PassedOver::ExpiryOff));
        }
        if matches!(self.head(id), Some(Head::Unsettled { .. })) {
            return Some(ExpiryOutcome::Passed(PassedOver::Unsettled));
        }
        let at_files = self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(id);
        if at_files {
            return Some(ExpiryOutcome::Passed(PassedOver::AtFiles));
        }
        match self.listed_unanchored(id, published.revision.value()) {
            Ok(Some(false)) => None,
            Ok(Some(true)) => Some(ExpiryOutcome::Passed(PassedOver::Listed)),
            // Nothing says whether the zone serves its journal, so the sweep fails and tries again
            // after its wait, as a change of records answers again.
            Ok(None) => Some(failed(format!(
                "the record of revision {} does not read",
                published.revision
            ))),
            Err(error) => Some(failed(error.to_string())),
        }
    }
}

impl crate::command::Locked<'_> {
    /// The sweep of zone `id` at `limit`, under the locks of the applier and of the clock: the
    /// change, the witness, the room, the checks, then the writes of `write.rs`.
    fn sweep_at(
        &self,
        turn: &Turn<'_>,
        id: &zone::ZoneId,
        held: super::super::updates::Held,
        limit: &Limit,
        (now, first): (i64, &First),
    ) -> ExpiryOutcome {
        let Some(live) = self.live.as_ref() else {
            return ExpiryOutcome::Passed(PassedOver::NotHeld);
        };
        let Some(through) = limit_of(limit.through) else {
            return ExpiryOutcome::Nothing;
        };
        let published = live.snapshot();
        let Some(before) = published
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        else {
            return ExpiryOutcome::Passed(PassedOver::NotHeld);
        };
        // The zone served holds every transaction of its journal before anything is judged.
        let bound = match self.bound(id, published.revision.value()) {
            Ok(bound) => bound,
            Err(failure) => return failed(failure.to_string()),
        };
        let serial_at = first.serial_at.or(|| self.wall_now());
        let Some(at) = u64::try_from(serial_at)
            .ok()
            .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        else {
            return failed(format!("the clock reads {serial_at}, before 1970"));
        };
        let scheme = before
            .overrides()
            .serial()
            .unwrap_or_else(|| published.server.zone_defaults().serial());
        let sweep = match before.remove_expired(through, scheme, at) {
            Ok(sweep) => sweep,
            Err(not) => return not_swept(id, not),
        };
        let (left, kept_bound) = (sweep.left, sweep.bound);
        // The due records that a refusal keeps past those of its change: the groups that the bound
        // of this sweep left, and those that no frame holds.
        let kept_after = left.saturating_add(kept_bound);
        let applied = match change_of(id, sweep) {
            Ok(applied) => applied,
            Err(outcome) => return outcome,
        };
        let removed = removed_by(&applied.change);
        // The serial counts from the row of the apex, before the room and the checks count it. The row
        // of a signed zone counts the serial of its versions.
        let is_signed = self.is_signed(before);
        let judged = match is_signed {
            true => Ok((applied, crate::command::witness::Written::Unjudged)),
            false => self.judge_writer(before, applied, scheme, (serial_at, now)),
        };
        let (applied, written) = match judged {
            Ok(judged) => judged,
            Err(reason) => return failed(reason),
        };
        let (carried, no_room) =
            match self.room_after(id, (before, &applied.zone), &applied.change, &published) {
                Ok(room) => room,
                Err(failure) => return failed(failure.to_string()),
            };
        match no_room {
            None => {}
            Some(crate::command::zone_files::room::NoRoom::File(reason)) => {
                return ExpiryOutcome::Refused {
                    check: SweepCheck::Room,
                    reason,
                    kept: removed.saturating_add(kept_after),
                };
            }
            // A full set waits for the checkpoints of the zones with updates, as an update does.
            Some(crate::command::zone_files::room::NoRoom::Set { reason, due }) => {
                let instant = std::time::Instant::now();
                for (zone, place) in due {
                    self.note_room(&zone, place, instant);
                }
                return failed(reason);
            }
        }
        let serials = (before.soa().serial, applied.zone.soa().serial);
        let command = Command {
            id: sweep_id(),
            origin: ChangeOrigin::Expiry {
                zone: id.as_str().to_owned(),
            },
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::RecordExpiry {
                zone: id.clone(),
                through,
                removed: u32::try_from(removed).unwrap_or(u32::MAX),
            },
        };
        // The frame of the sweep, encoded and held to the bound of the writer before anything is
        // written, so a frame that the append would refuse writes no row and no witness. The
        // selection holds the same bound, so this refuses only where its count of the frame falls
        // short of the encoding.
        let sequence = match &bound {
            Bound::Journal(open) => open.place().sequence.checked_add(1),
            Bound::None => Some(1),
        };
        let digest = super::super::updates::command_digest(&command.id);
        if let Err(outcome) = frame_fits(
            id,
            (sequence, digest, serials, now),
            &applied.change,
            removed.saturating_add(kept_after),
        ) {
            return outcome;
        }
        let counts = (removed, left, kept_bound);
        if is_signed {
            let write = write::SignedSweep {
                command: &command,
                digest,
                published: &published,
                before,
                applied,
                scheme,
                journal: bound,
                held,
                carried,
                through: limit.through,
                now,
            };
            return self.write_signed_sweep(live, turn, write, counts);
        }
        let zones = match self.set_with(&published, held, applied.zone) {
            Ok(zones) => zones,
            Err(super::super::updates::UpdateFailed::Refused { reason, .. }) => {
                return ExpiryOutcome::Refused {
                    check: SweepCheck::CrossFile,
                    reason,
                    kept: removed.saturating_add(kept_after),
                };
            }
            Err(failure) => return failed(failure.to_string()),
        };
        // The list of differences of the zone, decided before anything is written, so the publish
        // serves the difference of the sweep for IXFR.
        let publish = crate::command::witness::lists::PublishedAs::Journal {
            id,
            base: before,
            change: &applied.change,
        };
        let (zones, emptied) = self.listed(zones, publish);
        self.write_sweep(
            write::Sweep {
                live,
                id,
                command: &command,
                change: &applied.change,
                written: &written,
                serials,
                bound,
                revision: published.revision.value(),
                zones,
                carried,
                emptied,
                now,
            },
            counts,
        )
    }
}

/// The outcome of a zone that [`zone::Zone::remove_expired`] takes no sweep of. The writer saw each
/// state but `Unreplayable` first, so these are a second guard.
fn not_swept(id: &zone::ZoneId, not: zone::NotSwept) -> ExpiryOutcome {
    match not {
        zone::NotSwept::ExpiryOff => ExpiryOutcome::Passed(PassedOver::ExpiryOff),
        zone::NotSwept::BuiltIn => ExpiryOutcome::Passed(PassedOver::NotHeld),
        zone::NotSwept::Off => ExpiryOutcome::Passed(PassedOver::Off),
        zone::NotSwept::Stopped => ExpiryOutcome::Passed(PassedOver::Stopped),
        zone::NotSwept::Frozen => ExpiryOutcome::Passed(PassedOver::Frozen),
        zone::NotSwept::Unreplayable => {
            tracing::error!(zone = %id, error = %not, "an expiry sweep does not replay");
            failed(not.to_string())
        }
    }
}

/// The change of `sweep` of zone `id` to write, or the outcome of a sweep that writes nothing: no
/// record due, due records that no frame holds and nothing else,
/// or a rule of the zone that refuses the zone after the sweep.
fn change_of(id: &zone::ZoneId, sweep: zone::ExpirySweep) -> Result<zone::Applied, ExpiryOutcome> {
    match sweep.outcome {
        zone::SweepOutcome::Nothing if sweep.bound == 0 => Err(ExpiryOutcome::Nothing),
        // Due records that no frame holds, and nothing else: a refusal, so the scheduler waits an
        // hour rather than waking at their time again at once.
        zone::SweepOutcome::Nothing => Err(ExpiryOutcome::Refused {
            check: SweepCheck::Bound,
            reason: format!(
                "{} records of zone {id} are past their expiry time, and their group is past what \
                 one frame of the journal holds",
                sweep.bound
            ),
            kept: sweep.bound.saturating_add(sweep.left),
        }),
        zone::SweepOutcome::Refused { error, change } => Err(ExpiryOutcome::Refused {
            check: SweepCheck::Rule,
            reason: error.to_string(),
            kept: removed_by(&change)
                .saturating_add(sweep.left)
                .saturating_add(sweep.bound),
        }),
        zone::SweepOutcome::Removes { change, zone } => Ok(zone::Applied {
            zone: *zone,
            change,
        }),
    }
}

/// Whether the frame of `change` of zone `id`, at `sequence` with `digest`, `serials` and the time
/// `now`, is one that the writer takes, encoded with nothing written. A frame past the bound of the
/// writer is a refusal for the bound, which keeps `kept` due records. Any other refusal of the
/// encoding is a failure, and a journal at its highest sequence too.
fn frame_fits(
    id: &zone::ZoneId,
    (sequence, digest, serials, now): (Option<u64>, [u8; 16], (Serial, Serial), i64),
    change: &zone::Change,
    kept: usize,
) -> Result<(), ExpiryOutcome> {
    let Some(sequence) = sequence else {
        return Err(failed(String::from(
            "the journal is at the highest sequence there is",
        )));
    };
    let time = u64::try_from(now).unwrap_or(0);
    let transaction = zone::journal::Transaction::change(sequence, serials, time, digest, change)
        .map_err(|error| failed(error.to_string()))?;
    match transaction.write(&mut Vec::new()) {
        Ok(_) => Ok(()),
        Err(error @ zone::journal::JournalError::TooLong { .. }) => Err(ExpiryOutcome::Refused {
            check: SweepCheck::Bound,
            reason: format!(
                "the frame of the sweep of zone {id} is past what one frame of the journal holds: \
                 {error}"
            ),
            kept,
        }),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// A failure before the row of the ledger.
fn failed(reason: String) -> ExpiryOutcome {
    ExpiryOutcome::Failed {
        reason,
        recorded: SweepRecorded::Nothing,
    }
}
