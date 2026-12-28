//! The freeze of a zone: the changes of its journal written into `records.zone`, and a freeze
//! transaction appended, so the operator can edit the files and no change comes in that does not
//! come from them.
//!
//! The command applier freezes under its lock, so no update, generation or checkpoint comes
//! between the steps. The journal holds the state, so a start reads it again
//! (`zone::journal::Outline::state`).

use crate::command::By;
use state::Outcome;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;
use tadoru_core::{Acting, ChangeOrigin, CommandState};
use zone::journal::Frozen;

use super::checkpoint::Asked;
use super::hooks;
use crate::command::StoppedHandle;
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::journal::updates::{Append, Bound, Head};
use crate::command::{CommandError, CommandId, ConfigManager, UpdateFailed};
use settings::error::ConfigError;

/// What a freeze did ([`ZonesHandle::freeze`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freeze {
    /// The zone is frozen by this freeze.
    Made(Frozen),
    /// A freeze stood already, and nothing was written.
    Already(Frozen),
}

// The step between the two locks of a freeze that the tests of this crate name here.
#[cfg(test)]
pub(in crate::command) use super::hooks::BETWEEN_LOCKS;

impl ZonesHandle<'_> {
    /// Freeze zone `zone` with the command `id` from `origin` at the time `now`.
    ///
    /// Under the lock of the applier, it first refuses a zone that this process holds stopped or
    /// whose last update did not settle, and a ledger that holds an unfinished command of a
    /// revision, or of this zone, which a start settles first. It reads the running revision
    /// verified, as the live snapshot serves it where the server serves. It refuses a zone that the
    /// revision does not hold or that its configuration turns off, finishes what a writer of the
    /// journal left, and then reads the journal as the next start reads it. A zone that
    /// reading stops, and a zone left at its files because nothing places them against its
    /// journal, are refused: a freeze never binds a journal to files that may lack its changes. A
    /// zone whose journal ends in a freeze that the reading holds answers that freeze and writes
    /// nothing. Otherwise it checkpoints the zone where change transactions sit after its base, so
    /// `records.zone` holds the zone at the head. A zone with none, such as a static zone, gets no
    /// checkpoint. The thaw reads the files in the config root, so the freeze puts those of the running
    /// revision there, with a copy of each file that it replaces or removes, and makes them and the
    /// pointer durable. It then records the command, makes the first journal of a zone that has none,
    /// and appends the freeze at the serial of the zone in its files, synced. The zone is
    /// unsettled until it is published frozen, and the ledger records the place of the freeze, as
    /// it records the place of an update, so a lost journal reads as lost.
    pub fn freeze(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<Freeze, CommandError> {
        self.manager
            .freeze_as(zone, id, (origin, authority, acting), now.value(), false)
    }

    /// [`ZonesHandle::freeze`] of a request that carries a key, so `id` names every try of it.
    /// A refusal, and a freeze that stands, are recorded under `id` as a failed command, under the
    /// lock that decided them, so a retry of the key gets that answer and never freezes later.
    pub fn freeze_keyed(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
    ) -> Result<Freeze, CommandError> {
        self.manager
            .freeze_as(zone, id, (origin, authority, acting), now.value(), true)
    }
}

impl ConfigManager {
    /// [`ZonesHandle::freeze`], keeping its refusal under `id` where `keyed`.
    fn freeze_as(
        &self,
        zone: &zone::ZoneId,
        id: CommandId,
        by: By,
        now: i64,
        keyed: bool,
    ) -> Result<Freeze, CommandError> {
        let summary = format!("zone freeze {zone}, refused");
        let (origin, acting) = (by.0.clone(), by.2.clone());
        // The refusals that need no journal come before the queue of the zone closes: a freeze that
        // is refused at once holds no update back and waits for nothing. A freeze that stands is
        // answered only as the journal reads, below. Its zone takes no update in the query path,
        // so its queue is empty and the wait returns at once.
        {
            // The purpose of a command and not of a write, so the word comes before the refusal of a
            // change of signed zones, which the gate below gives before anything is written.
            let applying = self.hold_applying_by(Purpose::Command, &by.1, None)?;
            // The word of the freeze covers all that it does: the checkpoint that it makes first is a
            // command of the server.
            self.ask_zone_held(&by, zone)?;
            // A change of signed zones that is not at its end has a row that waits, which refuses a
            // freeze below and keeps that refusal under the key. So its gate comes first.
            applying.locked().nothing_open()?;
            // A zone that owes the result of a change of records tries it first, and is in the
            // way where it stays owed, so the refusal is kept under no key.
            self.frozen_refusal(zone)?;
            applying.locked().settle_for_files(zone)?;
            applying.locked().tried_refusal(zone)?;
            if let Err(error) = applying.locked().refused_at_once(zone) {
                return Err(self.kept_refusal(
                    keyed,
                    &id,
                    (&origin, &acting),
                    &summary,
                    error,
                    now,
                ));
            }
        }
        let _closed = self.close_updates(zone);
        self.wait_for_updates(zone);
        hooks::between_locks(self);
        // Every owed result is tried again with the lock, as for every generation, a result that
        // the zone came to owe between the two locks included. The zone can have another name by
        // now, so its word is asked again.
        let mut tried = self.hold_applying_asked_for(&by, zone, Purpose::Command, None)?;
        tried.locked().nothing_open()?;
        self.frozen_refusal(zone)?;
        // An end that the clients wait for comes first, and no key keeps this refusal. A write that
        // needs a run is not at its end either.
        tried.locked().settle_for_files(zone)?;
        if tried.locked().unsettled().has_run(zone) {
            return Err(CommandError::Busy);
        }
        self.owed_refusal(zone)?;
        let answer = tried.locked().refused_at_once(zone).and_then(|revision| {
            self.freeze_locked(
                &mut tried,
                zone,
                id.clone(),
                (origin.clone(), acting.clone()),
                now,
                revision.value(),
            )
        });
        match answer {
            Ok(Freeze::Already(frozen)) if keyed => {
                let problem = format!("zone {zone} is frozen already, at serial {}", frozen.serial);
                self.keep_refused(&id, (&origin, &acting), &summary, &problem, now)?;
                Ok(Freeze::Already(frozen))
            }
            Err(error) => {
                Err(self.kept_refusal(keyed, &id, (&origin, &acting), &summary, error, now))
            }
            made => made,
        }
    }

    /// `error`, recorded under `id` as a failed command where `keyed` and it is a refusal, under
    /// the lock of the applier that the caller holds. An id that the ledger holds already, as a
    /// command that came this far, keeps its row. Where the row cannot be written, the error of
    /// the ledger is the answer, so no retry meets a key that holds nothing.
    pub(in crate::command) fn kept_refusal(
        &self,
        keyed: bool,
        id: &CommandId,
        by: (&ChangeOrigin, &Acting),
        summary: &str,
        error: CommandError,
        now: i64,
    ) -> CommandError {
        if !keyed || !matches!(error, CommandError::Invalid(_)) {
            return error;
        }
        match self.keep_refused(id, by, summary, &error.to_string(), now) {
            Ok(()) => error,
            Err(kept) => kept,
        }
    }

    /// Record command `id` as failed with `problem`, where the ledger holds no row of it yet.
    pub(in crate::command) fn keep_refused(
        &self,
        id: &CommandId,
        (origin, acting): (&ChangeOrigin, &Acting),
        summary: &str,
        problem: &str,
        now: i64,
    ) -> Result<(), CommandError> {
        // As `refuse_on` records a refused key: a row with no revision and no zone, failed at once.
        if let Outcome::Recorded(_) =
            self.control
                .record(id, origin, acting, summary, UnixSeconds::new(now))?
        {
            self.control.set_state(
                id,
                CommandState::Failed,
                Some(problem),
                UnixSeconds::new(now),
            )?;
        }
        Ok(())
    }

    /// Close the queue of updates of zone `zone` until the guard drops ([`crate::command::UpdatesWaiting`]).
    /// Without the hook there is no queue to close.
    fn close_updates<'m>(&'m self, zone: &zone::ZoneId) -> Option<ClosedQueue<'m>> {
        let updates = self.updates_waiting.as_deref()?;
        updates.close(zone);
        Some(ClosedQueue {
            updates,
            zone: zone.clone(),
        })
    }

    /// Wait, outside the lock of the applier, until no update of zone `zone` waits in the queue of
    /// the query path, at most for the deadline of an update ([`crate::command::UpdatesWaiting`]). The
    /// updates take the lock in the meantime and apply. The queue is closed while this waits, so
    /// the count only falls. Where it is still not empty at the deadline, the freeze goes on, and
    /// an update that comes to the applier after it is refused with the code 18 of a frozen zone.
    /// A count of none returns at once. Without the hook, as for the command line offline, there
    /// is no queue and nothing to wait for.
    fn wait_for_updates(&self, zone: &zone::ZoneId) {
        let Some(updates) = &self.updates_waiting else {
            return;
        };
        if updates.waiting(zone) == 0 {
            return;
        }
        let until = std::time::Instant::now() + updates.longest(zone);
        while updates.waiting(zone) > 0 && std::time::Instant::now() < until {
            std::thread::sleep(UPDATES_POLL);
        }
    }
}

impl crate::command::Locked<'_> {
    /// The refusals of a freeze that read no journal, under the lock of the applier, and the
    /// revision that runs: a thaw that waits for the start, a stopped or unsettled zone, an
    /// unfinished command, and a live snapshot of another revision.
    fn refused_at_once(&self, zone: &zone::ZoneId) -> Result<Revision, CommandError> {
        // A freeze after a thaw that waits for the start would follow the freeze before it.
        if let Some(waits) = self.thaw_waits()?
            && waits.zone == *zone
        {
            let first =
                "a thaw of the zone waits for the start to append it. Start the server first";
            return Err(refused(self, zone, waits.left.as_deref().unwrap_or(first)));
        }
        if let Some(reason) = self.zone_book().stop_reason(zone) {
            return Err(refused(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        // A zone that waits for its serial to move past the serial that it served takes no freeze
        // in either phase, so no freeze lands between the wait and its move.
        if let Some(reason) = self.witness_wait_of(zone) {
            return Err(refused(
                self,
                zone,
                &format!("the zone waits for the serial witness: {reason}. Try again"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(refused(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        self.no_unfinished_command(zone)?;
        let Some(revision) = self.verified_current()? else {
            return Err(refused(self, zone, "no revision runs"));
        };
        // A secondary keeps no journal, so it holds no freeze.
        self.refuse_onto_journalless(zone)?;
        if let Some(live) = &self.live {
            let live = live.revision();
            if live != settings::live::Live::NOTHING_PUBLISHED && live != revision {
                return Err(refused(
                    self,
                    zone,
                    &format!(
                        "revision {revision} runs and revision {live} serves, so a start or a \
                         generation settles them first"
                    ),
                ));
            }
        }
        Ok(revision)
    }
}

impl ConfigManager {
    /// The rest of [`ZonesHandle::freeze`], under the lock of the applier, on `revision`.
    fn freeze_locked(
        &self,
        tried: &mut crate::command::applying::AfterTry<'_>,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, acting): (ChangeOrigin, Acting),
        now: i64,
        revision: u64,
    ) -> Result<Freeze, CommandError> {
        let served = self.served_at_files(zone, revision)?;
        self.finish_journal(zone, revision)
            .map_err(|failure| match failure {
                UpdateFailed::Command(error) => error,
                other => refused(self, zone, &other.to_string()),
            })?;
        // The journal as the next start reads it, its order and the serial of a freeze included.
        let record = self
            .recorded_generation(Revision::new(revision))?
            .ok_or_else(|| refused(self, zone, "the running revision has no record"))?;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let reading = self
            .replay_one(
                &zones_dir,
                &served,
                crate::command::journal::updates::ZoneRecord::in_generation(&record, zone),
                revision,
                crate::command::journal::updates::ReadFor::Generation,
            )
            .map_err(|stop| {
                tried.locked().stop_where_it_differs(zone, &stop);
                refused(self, zone, &stop.refusal())
            })?;
        if let Some(reason) = reading.at_files {
            return Err(refused(
                self,
                zone,
                &at_files_refusal(zone, reason, reading.frozen()),
            ));
        }
        if let Some(frozen) = reading.frozen() {
            return Ok(Freeze::Already(frozen));
        }
        // An id that the ledger holds already writes nothing, checked before the checkpoint, so a
        // repeated id makes no revision either. The row below still refuses one that comes between.
        if self.control.get(&id)?.is_some() {
            return Err(refused(
                self,
                zone,
                &format!("command {id} was recorded before, so this freeze writes nothing"),
            ));
        }
        let revision = if self.changes_past_base(zone, revision)? {
            self.checkpoint_locked(
                tried.generation()?,
                zone,
                now,
                Some(revision),
                (Asked::Freeze, acting.clone()),
            )?;
            self.verified_current()?
                .ok_or_else(|| refused(self, zone, "no revision runs after the checkpoint"))?
        } else {
            Revision::new(revision)
        };
        self.put_files_for_thaw(zone, revision)?;
        // The zone at its files after the checkpoint is the zone at the head of its journal.
        let serial = self.served_at_files(zone, revision.value())?.soa().serial;

        let summary = format!("zone freeze {zone} at serial {serial}");
        match self.control.record_without_revision(
            &id,
            &origin,
            &acting,
            &summary,
            &[zone.as_str()],
            UnixSeconds::new(now),
        )? {
            Outcome::Recorded(()) => {}
            Outcome::AlreadyRecorded(_) => {
                return Err(refused(
                    self,
                    zone,
                    &format!("command {id} was recorded before, so this freeze writes nothing"),
                ));
            }
        }
        let fail = |problem: String| -> CommandError {
            match self.control.set_state(
                &id,
                CommandState::Failed,
                Some(&problem),
                UnixSeconds::new(now),
            ) {
                Ok(()) => refused(self, zone, &problem),
                Err(error) => CommandError::from(error),
            }
        };
        let bound = self
            .bound(zone, revision.value())
            .map_err(|failure| fail(failure.to_string()))?;
        let journal = match bound {
            Bound::Journal(journal) => journal,
            Bound::None => self
                .made_journal(zone, revision.value())
                .map_err(|failure| fail(failure.to_string()))?,
        };
        let (held, header_base) = (journal.place(), journal.header_base());
        let is_signed = self.signing_bar(zone).is_some();
        let appended = match is_signed {
            true => (tried.locked()).append_freeze(zone, journal, (&id, serial, now)),
            false => { journal }.append_freeze(&id, serial, now, true),
        };
        let (place, history) = match appended {
            // The zone owes the end of this freeze, and a later turn takes its frame back.
            Err(Append::Io { reason, .. }) if is_signed => {
                return Err(refused(
                    self,
                    zone,
                    &format!(
                        "the server does not know whether the freeze is on the disk: {reason}. It \
                         tries again each minute to take the freeze back. Make sure that the disk is \
                         healthy"
                    ),
                ));
            }
            Ok(appended) => appended,
            // A write to the disk that failed can leave the freeze whole or not at all, so the
            // zone is unsettled, as after such an append of an update. The row stays at
            // `received`, and the recovery of the next start decides it by its digest.
            Err(Append::Io { reason, .. }) => {
                self.set_head(zone, Head::Unsettled { known: held });
                return Err(refused(
                    self,
                    zone,
                    &format!("the freeze may not be on the disk: {reason}"),
                ));
            }
            Err(Append::Refused(reason)) => return Err(fail(reason)),
        };
        let frozen = Frozen {
            sequence: place.sequence,
            serial,
            since: u64::try_from(now).unwrap_or(0),
        };
        // The files of the zone wait from the moment the freeze is on the disk, before any hook
        // runs: a zones hook that panics leaves the freeze there, and a later pass or projection of
        // this process reads the map (`files_held`).
        self.frozen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(zone.clone(), frozen);
        // A freeze changes no record, and its point moves.
        tried
            .locked()
            .times_queue(crate::command::record_times::Pending::Kept(zone.clone()));
        // The zone is unsettled until the publish returns, as after the append of an update: a
        // zones hook that panics leaves the freeze on the disk and the query path thawed, and the
        // next update meets the unsettled zone rather than the thawed one.
        self.set_head(zone, Head::Unsettled { known: place });
        if let Some(live) = &self.live {
            let published = live.snapshot();
            live.publish_zones(
                std::sync::Arc::new(published.zones.with_frozen(&[(zone.clone(), frozen)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit.commit_zones(zones);
                    }
                },
            );
        }
        self.set_head(
            zone,
            Head::At {
                place,
                history,
                revision: revision.value(),
                header_base,
            },
        );
        // As an update: the freeze is on the disk and served, so a ledger that does not finish the
        // row takes its place alone, and the recovery of the next start finishes the row from the
        // journal by its digest.
        let finished = || {
            self.control.finish_in_journals(
                &id,
                CommandState::Activated,
                None,
                UnixSeconds::new(now),
                &[place],
            )
        };
        if let Err(error) = finished().or_else(|_| finished()) {
            self.control
                .record_highest(place)
                .map_err(CommandError::from)?;
            tracing::warn!(
                command = %id,
                %zone,
                %error,
                "a zone is frozen, and the ledger took the place of the freeze alone, so the next \
                 start normally finishes its row"
            );
        }
        Ok(Freeze::Made(frozen))
    }

    /// Whether the files of zone `zone` wait for its thaw, as a writer of them reads it. After a
    /// replay, the start's or a generation's, the frozen state that it published says, and nothing
    /// is read. Before one, as in the pass of the start, the journal says, read as the replay
    /// reads it ([`crate::command::journal::updates::freeze_in`]). Only a journal that is not there says that the
    /// zone is not frozen: a journal that does not read, that holds another zone, that is damaged,
    /// or whose marks are out of order holds the files, and the replay says what the zone is. So
    /// does a place that cannot be read through held directories ([`zone_store::journal::held`]):
    /// a link, anything but a regular file, or a read that fails.
    ///
    /// Where the process holds the serial witness, a zone that is not frozen and whose freeze
    /// state is in doubt holds its files too, until a statement of the operator and a start:
    /// its edit must not reach a revision while it can still be frozen. After
    /// a replay, the doubt that the process holds says. Before the first one, a journal that is
    /// there holds the files until the replay reads it, since only that reading says whether the
    /// freeze state is in doubt, and a journal that is not there holds them where the replay would
    /// read it as gone. Every writer of the files of a zone meets the hold, as it meets a freeze:
    /// the pass over the configuration root and each command.
    pub(crate) fn files_held(&self, zone: &zone::ZoneId) -> Held {
        if self.frozen_read.load(std::sync::atomic::Ordering::Acquire) {
            let frozen = self
                .frozen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .of(zone);
            return match frozen {
                Held::Frozen(frozen) => Held::Frozen(frozen),
                held => self.doubt_held(zone).map_or(held, Held::Doubted),
            };
        }
        hooks::journal_read();
        // Through held directories, so a link, a named pipe or a socket at the place of the
        // journal holds the files, and no writer waits on the place for ever.
        let bytes = match zone_store::journal::held::read(&self.roots.state.path, zone) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return self
                    .gone_before_replay(zone)
                    .map_or(Held::Free, Held::Doubted);
            }
            Err(unread) => return Held::Unread(format!("the journal cannot be read: {unread}")),
        };
        match crate::command::journal::updates::freeze_in(zone, &bytes) {
            Ok(Some(frozen)) => Held::Frozen(frozen),
            // Its doubt is the replay's to read, with the chain, the marks and the base that the
            // replay checks: the files wait for it.
            Ok(None) if self.holds_witness() => Held::Unread(String::from(
                "the start reads the journal before it takes an edit of the zone",
            )),
            Ok(None) => Held::Free,
            Err(why) => Held::Unread(why),
        }
    }

    /// Note that each new zone of `moves` waits because the directories of frozen zones vanished,
    /// and give the pairs of a new zone and a vanished zone that this process did not note before.
    pub(crate) fn first_moves(
        &self,
        moves: &std::collections::BTreeMap<zone::ZoneId, Vec<zone::ZoneId>>,
    ) -> Vec<(zone::ZoneId, zone::ZoneId)> {
        let mut logged = self
            .logged_moves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut first = Vec::new();
        for (zone, from) in moves {
            for vanished in from {
                if logged.insert((zone.clone(), vanished.clone())) {
                    first.push((zone.clone(), vanished.clone()));
                }
            }
        }
        first
    }

    /// Note that the files of `zone`, held as `held`, wait, and say whether this is the first time
    /// for this freeze in this process. A freeze is its zone and its sequence, so a later freeze of
    /// the zone is noted again.
    pub(crate) fn first_wait(&self, zone: &zone::ZoneId, held: &Held) -> bool {
        let key = match held {
            Held::Free => return false,
            Held::Frozen(frozen) => WaitKey::Frozen(frozen.sequence),
            Held::Unread(_) => WaitKey::Unread,
            Held::Doubted(_) => WaitKey::Doubted,
            Held::Stopped(frozen) => WaitKey::Stopped(frozen.sequence),
        };
        self.first_logged(zone, key)
    }

    /// The same for the files of a signed zone that wait for the clock.
    pub(crate) fn first_clock_wait(&self, zone: &zone::ZoneId) -> bool {
        self.first_logged(zone, WaitKey::Clock)
    }

    /// Say which zones the running pass of the watcher leaves for the clock, in the place of the ones
    /// before. No projection writes over an edit of such a zone, or brings back a file of it.
    pub(crate) fn wait_for_clock(&self, zones: impl Iterator<Item = zone::ZoneId>) {
        *self
            .clock_waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = zones.collect();
    }

    /// Whether `path` is a file of a zone whose edits wait for the clock.
    pub(crate) fn waits_for_clock(&self, path: &std::path::Path) -> bool {
        zone_of_path(path).is_some_and(|zone| {
            self.clock_waits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&zone)
        })
    }

    /// The zones whose edits wait for the clock.
    pub(crate) fn zones_at_clock(&self) -> std::collections::BTreeSet<zone::ZoneId> {
        let waits = self.clock_waits.lock();
        waits
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn first_logged(&self, zone: &zone::ZoneId, key: WaitKey) -> bool {
        self.logged_waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((zone.clone(), key))
    }

    /// Why an unfinished command of the ledger comes before a freeze or a thaw of `zone`: a
    /// command of a revision, or one without a revision that names `zone` or no zone, which waits
    /// for every zone. The command `except`, which asks, is none of them. `None` where
    /// none does.
    pub(in crate::command) fn waiting_command(
        &self,
        zone: &zone::ZoneId,
        except: Option<&CommandId>,
    ) -> Result<Option<String>, CommandError> {
        let waits = self.waiting_row(zone, except)?;
        Ok(waits.map(|command| self.waiting_words(zone, &command)))
    }

    /// Why `command`, a row of [`ConfigManager::waiting_row`], comes before a change of `zone`.
    pub(in crate::command) fn waiting_words(
        &self,
        zone: &zone::ZoneId,
        command: &state::Recorded,
    ) -> String {
        // No start serves a change of records of a zone that nothing can sign.
        let when = match command.revision.is_none() && self.is_held(zone) {
            true => {
                ": the next one for a freeze, and one after the hold of the zone ends for a change \
                 of records"
            }
            false => " first",
        };
        format!(
            "command {} is {}, and a start settles it{when}",
            command.id,
            command.state.label()
        )
    }

    /// The row of the unfinished command that [`ConfigManager::waiting_command`] names.
    pub(in crate::command) fn waiting_row(
        &self,
        zone: &zone::ZoneId,
        except: Option<&CommandId>,
    ) -> Result<Option<state::Recorded>, CommandError> {
        for command in self.control.unfinished()? {
            if except == Some(&command.id) {
                continue;
            }
            let of_zone = command.revision.is_none() && {
                let zones = self.control.zones_of(&command.id)?;
                zones.is_empty() || zones.iter().any(|held| held == zone.as_str())
            };
            if command.revision.is_some() || (of_zone && !self.is_key_alone(zone, &command.id)?) {
                return Ok(Some(command));
            }
        }
        Ok(None)
    }

    /// Whether `command` gives a key file alone to `zone`, which is neither signed nor held. A freeze,
    /// a thaw and a checkpoint of the zone do not wait for it.
    fn is_key_alone(&self, zone: &zone::ZoneId, command: &CommandId) -> Result<bool, CommandError> {
        if self.signing_bar(zone).is_some() {
            return Ok(false);
        }
        // The list of unfinished rows leaves out what each one changed.
        let row = self.control.get(command)?;
        let keys = row.as_ref().and_then(state::KeysRow::of);
        Ok(keys.is_some_and(|keys| keys.serial.is_none()))
    }

    /// The zone `zone` at the files of revision `revision`. A zone that the revision does not hold,
    /// or that its configuration turns off, is refused.
    fn served_at_files(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
    ) -> Result<zone::Zone, CommandError> {
        let files = self.current_files(Some(Revision::new(revision)))?;
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, &files, zone)?;
        if parts.meta.is_none() {
            return Err(refused(
                self,
                zone,
                &format!("revision {revision} holds no such zone"),
            ));
        }
        let served = settings::zones::one(root, zone, &parts)?;
        if !served.enabled() {
            return Err(refused(
                self,
                zone,
                "its configuration turns it off, and a zone that answers nothing takes no freeze",
            ));
        }
        Ok(served)
    }

    /// Whether the journal of `zone` holds a change transaction past the point that its files
    /// hold under revision `revision`: the floor of its chain, the base of its marks, or else the
    /// base of its header. A zone with no journal holds none.
    pub(in crate::command) fn changes_past_base(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
    ) -> Result<bool, CommandError> {
        if std::fs::symlink_metadata(self.journal_path(zone)).is_err() {
            return Ok(false);
        }
        let reading = self.journal_outline(zone)?;
        let record = self
            .recorded_generation(Revision::new(revision))?
            .ok_or_else(|| refused(self, zone, "the running revision has no record"))?;
        self.changes_in(zone, &record, &reading)
    }

    /// Whether `reading`, the journal of `zone`, holds a change transaction past the point that
    /// its files hold under the generation `record`: the floor of its chain, the base of its
    /// marks, or else the base of its header.
    pub(in crate::command) fn changes_in(
        &self,
        zone: &zone::ZoneId,
        record: &crate::generation::ConfigGeneration,
        reading: &zone::journal::Outline,
    ) -> Result<bool, CommandError> {
        let revision = record.revision;
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str());
        let listed = record.unmarked.iter().any(|listed| listed == zone.as_str());
        let anchored = self
            .chain_of_zone(zone, revision, marks, listed, Some(&reading.header))
            .map_err(CommandError::from)?;
        let base = super::checkpoint::base_of(
            anchored.as_ref().map(|(chain, _)| chain),
            marks,
            reading.header.base,
        );
        Ok(reading
            .frames
            .iter()
            .any(|frame| frame.sequence > base && frame.kind == zone::journal::Kind::Change))
    }
}

impl StoppedHandle<'_> {
    /// How a restore takes each frozen journal `journals` of the state root, as
    /// [`zone_store::journal::frozen_zones`] read them: held, where the running revision holds the
    /// zone, its journal reads whole and no thaw of the running generation waits for it, and else
    /// an orphan, a damaged journal or a waiting thaw. The caller reads the journals once, and
    /// refuses where a place among them cannot be read, so this judges the very journals that it
    /// read. An error where the running revision has no record to read.
    pub fn frozen_at_restore(
        self,
        journals: Vec<(zone::ZoneId, zone_store::journal::FrozenJournal)>,
    ) -> Result<Vec<(zone::ZoneId, zone_store::journal::FrozenAtRestore)>, CommandError> {
        use zone_store::journal::{FrozenAtRestore, FrozenJournal};
        if journals.is_empty() {
            return Ok(Vec::new());
        }
        let record = match self
            .manager
            .generations
            .current()
            .map_err(CommandError::Invalid)?
        {
            Some(revision) => {
                Some(self.manager.recorded_generation(revision)?.ok_or_else(|| {
                    CommandError::Invalid(ConfigError::invalid(
                        self.manager.control.path(),
                        "generation",
                        format!("the running revision {revision} has no record to read"),
                    ))
                })?)
            }
            None => None,
        };
        let holds = |zone: &zone::ZoneId| {
            let meta = std::path::Path::new(crate::ZONES_DIR)
                .join(zone.as_str())
                .join(settings::zones::META);
            record
                .as_ref()
                .is_some_and(|record| record.manifest.iter().any(|entry| entry.path == meta))
        };
        // The kind from the `zone.toml` alone, as the check of the stubs of a restore reads it, so
        // a stub whose other files do not read is no zone that a thaw takes.
        let stub = |zone: &zone::ZoneId| {
            record.as_ref().is_some_and(|record| {
                self.manager.kind_in(record, zone) == crate::command::hand_edit::Running::Stub
            })
        };
        journals
            .into_iter()
            .map(|(zone, journal)| {
                let at = match journal {
                    FrozenJournal::Damaged(freeze) => FrozenAtRestore::Damaged(freeze),
                    FrozenJournal::Whole(freeze) if !holds(&zone) => {
                        FrozenAtRestore::Orphan(freeze)
                    }
                    FrozenJournal::Whole(freeze) if stub(&zone) => {
                        FrozenAtRestore::HeldStub(freeze)
                    }
                    FrozenJournal::Whole(freeze)
                        if self.manager.thawed_by_waiting(
                            &zone,
                            freeze.sequence,
                            freeze.serial,
                        )? =>
                    {
                        FrozenAtRestore::Waiting(freeze)
                    }
                    FrozenJournal::Whole(freeze) => FrozenAtRestore::Held(freeze),
                };
                Ok((zone, at))
            })
            .collect()
    }
}

/// The queue of updates of a zone, closed for a freeze until this drops.
struct ClosedQueue<'m> {
    updates: &'m dyn crate::command::UpdatesWaiting,
    zone: zone::ZoneId,
}

impl Drop for ClosedQueue<'_> {
    fn drop(&mut self) {
        self.updates.open(&self.zone);
    }
}

/// How often a freeze looks at the queue of updates of its zone while it waits.
const UPDATES_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// The refusal of a freeze of `zone`, naming its `zone.toml` in the config root. The refusal of a
/// freeze of `zone`, which serves its files for `reason`: a freeze would bind its journal to files
/// that may lack its updates. Each reason names the way that works for it:
///
/// - a journal that is missing and not lost: the first update makes it again, as a
///   remake, and a remake refuses the zone, which serves its files;
/// - a journal that is missing where the zone has no anchor, and a journal that the ledger does not
///   say was made while the revision was served: no update makes it again, and a remake does;
/// - a zone that the revision lists as unmarked, with its journal: a checkpoint by hand;
/// - a ledger that does not read: nothing until it reads again.
///
/// Where the journal ends in a freeze that stands, `frozen`, the thaw comes first, whatever the
/// reason: the checkpoint and the remake refuse a frozen journal, and after the thaw the freeze
/// lands. A journal that is missing holds no freeze.
fn at_files_refusal(
    zone: &zone::ZoneId,
    reason: crate::command::journal::updates::AtFilesReason,
    frozen: Option<Frozen>,
) -> String {
    use crate::command::journal::updates::AtFilesReason;
    let way = match (reason, frozen) {
        (_, Some(frozen)) => format!(
            "Its journal ends in the freeze at serial {}, which stands, so thaw the zone first: \
             `tadoru zone thaw {zone}`. Then freeze the zone again",
            frozen.serial
        ),
        (reason, None) => match reason {
            AtFilesReason::JournalMissing => format!(
                "Make one update of the zone first, a change of its records through POST \
             /api/zones/{zone}/records or an RFC 2136 update that its update policy allows, which \
             makes its journal again. Then freeze the zone"
            ),
            AtFilesReason::MissingUnmarked | AtFilesReason::NotMadeWhileServed => format!(
                "`tadoru zone journal remake {zone}` makes its journal again from its files, and drops \
             the updates past them. Then freeze the zone"
            ),
            AtFilesReason::Unmarked => {
                format!("A checkpoint by hand comes first: `tadoru zone checkpoint {zone}`")
            }
            AtFilesReason::LedgerUnread => {
                "Freeze the zone again once the ledger reads".to_string()
            }
        },
    };
    format!(
        "it serves its files, because {reason}. A freeze would bind its journal to files that may \
         lack its updates. {way}"
    )
}

pub(in crate::command) fn refused(
    manager: &ConfigManager,
    zone: &zone::ZoneId,
    problem: &str,
) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::META),
        "freeze",
        format!("zone {zone} takes no freeze: {problem}"),
    ))
}

/// What the files of a zone wait for, by which each wait is logged once in a process: the freeze of
/// this sequence, a journal that did not say, a doubt of the freeze state, or the clock. A wait for the replay
/// of the start and a doubt that the replay finds after it are two lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WaitKey {
    Frozen(u64),
    Unread,
    Doubted,
    Stopped(u64),
    Clock,
}

/// Whether the files of a zone wait for its thaw ([`ConfigManager::files_held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Held {
    /// The zone is not frozen, and its files take changes.
    Free,
    /// The zone is frozen by this freeze, and its files wait for its thaw.
    Frozen(Frozen),
    /// Before a replay, the journal of the zone does not say, for this reason. Its files wait,
    /// because the start can still find the zone frozen.
    Unread(String),
    /// The zone is not frozen by its journal, and its freeze state is in doubt, with the reason of
    /// its stop and its way out. Its files wait for a statement of the operator and a
    /// start, because the journal can have lost a freeze.
    Doubted(String),
    /// The journal of the zone ended in this freeze at its last whole reading, and this process stops
    /// the zone, for whatever cause. Its files wait as those of a frozen zone, but it takes no thaw
    /// while it is stopped. Only its deletion passes, because a stop that comes back at each start
    /// leaves no other way.
    Stopped(Frozen),
}

/// The freezes in which the journals of the zones end. The map of the zones that are not stopped is
/// what each trigger reads, and the one of the stopped zones holds their files alone.
#[derive(Debug, Default)]
pub(in crate::command) struct Freezes {
    standing: std::collections::HashMap<zone::ZoneId, Frozen>,
    stopped: std::collections::HashMap<zone::ZoneId, Frozen>,
}

impl Freezes {
    /// Take `all`, the freezes that the journals say, in the place of the ones before. The reading
    /// stopped each zone of `unread` for a journal that did not read. It says nothing of a thaw, so the
    /// freeze known before stays.
    pub(in crate::command) fn replace(
        &mut self,
        all: &[(zone::ZoneId, Frozen)],
        unread: &[zone::ZoneId],
        stopped: &std::collections::HashMap<zone::ZoneId, std::sync::Arc<str>>,
    ) {
        let known = |zone| self.standing.get(zone).or_else(|| self.stopped.get(zone));
        let kept = unread.iter().map(|zone| (zone, known(zone)));
        let kept = kept.filter_map(|(zone, frozen)| Some((zone.clone(), *frozen?)));
        let kept: Vec<_> = kept.collect();
        let all = all.iter().cloned();
        (self.stopped, self.standing) = all.partition(|(zone, _)| stopped.contains_key(zone));
        self.stopped.extend(kept);
    }

    /// Whether the files of `zone` wait for a freeze here.
    fn of(&self, zone: &zone::ZoneId) -> Held {
        let standing = self.standing.get(zone).copied().map(Held::Frozen);
        let stopped = || self.stopped.get(zone).copied().map(Held::Stopped);
        standing.or_else(stopped).unwrap_or(Held::Free)
    }

    pub(in crate::command) fn insert(&mut self, zone: zone::ZoneId, frozen: Frozen) {
        self.stopped.remove(&zone);
        self.standing.insert(zone, frozen);
    }

    /// Take note that this process stops `zone`. A frozen one keeps its files, and gives up its
    /// triggers.
    pub(in crate::command) fn stop(&mut self, zone: &zone::ZoneId) {
        self.stopped.extend(self.standing.remove_entry(zone));
    }

    /// Forget each zone that `keep` does not name. A stopped one goes with its freeze, so the log says
    /// it: no refusal told a person to thaw it first.
    pub(in crate::command) fn retain(&mut self, keep: impl Fn(&zone::ZoneId) -> bool) {
        self.standing.retain(|zone, _| keep(zone));
        self.stopped.retain(|zone, frozen| {
            let stays = keep(zone);
            if !stays {
                tracing::warn!(
                    %zone,
                    serial = frozen.serial.value(),
                    "a stopped zone was deleted with its freeze, and with each edit of its files that \
                     waited for a thaw"
                );
            }
            stays
        });
    }
}

impl ConfigManager {
    /// Whether this process knows a freeze of `zone`, stopped or not.
    pub(in crate::command) fn knows_freeze_of(&self, zone: &zone::ZoneId) -> bool {
        let freezes = self.frozen.lock();
        let freezes = freezes.unwrap_or_else(std::sync::PoisonError::into_inner);
        freezes.of(zone).waits()
    }
}

impl ZonesHandle<'_> {
    /// The serial of the freeze that a deletion of `zone` drops: the one of a zone that is stopped. A
    /// frozen zone that is not stopped is not deleted.
    pub fn freeze_that_a_deletion_drops(self, zone: &zone::ZoneId) -> Option<dns_proto::Serial> {
        match self.manager.files_held(zone) {
            Held::Stopped(frozen) => Some(frozen.serial),
            _ => None,
        }
    }
}

impl std::ops::Deref for Freezes {
    type Target = std::collections::HashMap<zone::ZoneId, Frozen>;

    fn deref(&self) -> &Self::Target {
        &self.standing
    }
}

impl Held {
    /// Whether the files wait.
    pub(crate) fn waits(&self) -> bool {
        !matches!(self, Self::Free)
    }
}

/// The zone of a path under `zones/<id>/`, whatever the rest of the path is: a file there that is
/// no file of a zone still belongs to the directory of the zone.
pub(crate) fn zone_of_path(path: &std::path::Path) -> Option<zone::ZoneId> {
    let mut parts = path.components();
    match (parts.next(), parts.next(), parts.next()) {
        (
            Some(std::path::Component::Normal(first)),
            Some(std::path::Component::Normal(id)),
            Some(_),
        ) if first == crate::ZONES_DIR => zone::ZoneId::new(id.to_str()?).ok(),
        _ => None,
    }
}

/// Which files of the config root wait for the thaw of a frozen zone, for one pass of the watcher
/// or one projection. Every path under `zones/<id>/`
/// of a frozen zone that the revision holds waits, whatever it holds and whoever wrote it. So does
/// every file of a zone that the revision does not hold where that zone came from a frozen one: its
/// `zone.toml` names the apex of the frozen zone, or it holds the same files with the same bytes,
/// every one. That is a frozen zone moved to another directory, and its files wait together. A file
/// that two zones share, such as a common include, says nothing alone. Where the directory of a
/// frozen zone is gone from the configuration root, every other zone that the revision does not
/// hold waits too, as the frozen zone renamed and edited, whatever it holds: one such zone is that
/// zone moved, and more than one leaves it unclear which moved where, so all of them wait. A pass
/// of the watcher says which directories are gone from what its walk saw ([`Waiting::saw`]), and
/// decides that rule once the walk is done ([`Waiting::walked`]), so one snapshot decides it.
pub(crate) struct Waiting<'m> {
    manager: &'m ConfigManager,
    /// Each file of the revision, with its digest.
    files: &'m crate::generation::Digests,
    /// The directory of the generation, where the `zone.toml` of a frozen zone is read for its apex.
    directory: std::path::PathBuf,
    held: std::collections::HashMap<zone::ZoneId, Held>,
    /// Each frozen zone of the revision, built at the first need.
    sources: Option<Vec<Directory>>,
    /// The files of each zone that the revision does not hold, as [`Waiting::note_new`] saw them.
    new: std::collections::BTreeMap<zone::ZoneId, Directory>,
    /// Each zone of `new`, and the frozen zone that it came from, decided once.
    moved: std::collections::BTreeMap<zone::ZoneId, Option<zone::ZoneId>>,
    /// The frozen zones of the revision whose directory is gone from the configuration root,
    /// decided at the first need.
    vanished: Option<Vec<zone::ZoneId>>,
    /// The zones whose directory the walk of a pass saw a path in, where a pass walks, and whether
    /// the walk is done.
    walk: Option<(std::collections::BTreeSet<zone::ZoneId>, bool)>,
    /// Each zone of `new` that waits only because frozen directories vanished, with those zones.
    pub(crate) moves: std::collections::BTreeMap<zone::ZoneId, Vec<zone::ZoneId>>,
    /// The frozen zones that a file waited for, and how each is held.
    pub(crate) zones: std::collections::BTreeMap<zone::ZoneId, Held>,
}

/// The files of the directory of one zone, by their path in it with their digests, and the apex
/// that its `zone.toml` names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Directory {
    zone: Option<zone::ZoneId>,
    files: std::collections::BTreeMap<std::path::PathBuf, [u8; 32]>,
    apex: Option<dns_proto::Name<'static>>,
}

impl Directory {
    /// Whether the zone of `self` came from the frozen zone of `frozen`: its `zone.toml` names the
    /// apex of the frozen zone, or it holds the same files with the same bytes, every one. A file
    /// that two zones share, such as a common include, says nothing alone.
    fn came_from(&self, frozen: &Directory) -> bool {
        let apex = self.apex.is_some() && self.apex == frozen.apex;
        let whole = !self.files.is_empty() && self.files == frozen.files;
        apex || whole
    }
}

impl<'m> Waiting<'m> {
    /// The waiting files of revision `revision`, whose files and digests are `files`.
    pub(crate) fn new(
        manager: &'m ConfigManager,
        files: &'m crate::generation::Digests,
        revision: Revision,
    ) -> Self {
        Self {
            manager,
            files,
            directory: manager.generations.directory(revision),
            held: std::collections::HashMap::new(),
            sources: None,
            new: std::collections::BTreeMap::new(),
            moved: std::collections::BTreeMap::new(),
            vanished: None,
            walk: None,
            moves: std::collections::BTreeMap::new(),
            zones: std::collections::BTreeMap::new(),
        }
    }

    /// Whether zone `zone` is one that the revision holds.
    fn holds(&self, zone: &zone::ZoneId) -> bool {
        self.files.contains_key(
            &std::path::Path::new(crate::ZONES_DIR)
                .join(zone.as_str())
                .join(settings::zones::META),
        )
    }

    /// How zone `zone` of the revision is held, read once.
    fn held(&mut self, zone: &zone::ZoneId) -> Held {
        let manager = self.manager;
        self.held
            .entry(zone.clone())
            .or_insert_with(|| manager.files_held(zone))
            .clone()
    }

    /// Note that the walk of a pass saw `path` in the configuration root, so the directory of its
    /// zone is there. Call it with every path of the walk, then [`Waiting::walked`].
    pub(crate) fn saw(&mut self, path: &std::path::Path) {
        let (seen, _) = self.walk.get_or_insert_with(Default::default);
        if let Some(zone) = zone_of_path(path) {
            seen.insert(zone);
        }
    }

    /// Note the directory at `relative` in the configuration root as seen by the walk of the pass,
    /// where it is the directory of a zone, an empty one too, which the files of the walk do not
    /// name. It comes from the same walk as the files ([`crate::command::walk_set_seeing`]): a
    /// listing of its own before the walk saw a frozen zone renamed in between under both names,
    /// so the zone was not gone and its new name did not wait. Found by review of the walk through
    /// held directories.
    pub(crate) fn saw_directory(&mut self, relative: &std::path::Path) {
        let (seen, _) = self.walk.get_or_insert_with(Default::default);
        let mut steps = relative.components();
        let (Some(first), Some(second), None) = (steps.next(), steps.next(), steps.next()) else {
            return;
        };
        if first.as_os_str() != std::ffi::OsStr::new(crate::ZONES_DIR) {
            return;
        }
        if let Some(zone) = second
            .as_os_str()
            .to_str()
            .and_then(|name| zone::ZoneId::new(name).ok())
        {
            seen.insert(zone);
        }
    }

    /// Whether a file of a zone that the revision does not hold is noted ([`Waiting::note_new`]).
    pub(crate) fn has_new(&self) -> bool {
        !self.new.is_empty()
    }

    /// Look at the directory of each frozen zone of the revision in the configuration root, for a
    /// projection, which walks nothing. Only a directory that is not there is gone, and any other
    /// failure of the look is the error, so the projection says why rather than hold every new zone.
    pub(crate) fn look_at_directories(&mut self) -> std::io::Result<()> {
        let root = self.manager.roots.config.path.clone();
        let frozen: Vec<zone::ZoneId> = self
            .sources()
            .iter()
            .filter_map(|source| source.zone.clone())
            .collect();
        let mut gone = Vec::new();
        for zone in frozen {
            if !directory_there(&root, &zone)? {
                gone.push(zone);
            }
        }
        self.vanished = Some(gone);
        Ok(())
    }

    /// Note that the walk of the pass is done, so the directories it did not see are gone.
    pub(crate) fn walked(&mut self) {
        self.walk.get_or_insert_with(Default::default).1 = true;
        self.vanished = None;
        self.moved.clear();
        self.moves.clear();
    }

    /// Whether zone `zone` of `path` is one that the revision holds.
    pub(crate) fn holds_path(&self, path: &std::path::Path) -> bool {
        zone_of_path(path).is_some_and(|zone| self.holds(&zone))
    }

    /// Note the files of a zone that the revision does not hold, each a path and its bytes, so a
    /// zone that came from a frozen one waits with them. Call it with every file of such zones
    /// before asking for any of them.
    pub(crate) fn note_new<'b>(
        &mut self,
        new: impl IntoIterator<Item = (&'b std::path::Path, &'b [u8])>,
    ) {
        for (path, bytes) in new {
            let Some(zone) = zone_of_path(path) else {
                continue;
            };
            if self.holds(&zone) {
                continue;
            }
            let directory = std::path::Path::new(crate::ZONES_DIR).join(zone.as_str());
            let Ok(inside) = path.strip_prefix(&directory) else {
                continue;
            };
            self.moved.remove(&zone);
            let noted = self.new.entry(zone).or_default();
            noted
                .files
                .insert(inside.to_path_buf(), crate::generation::digest_of(bytes));
            if inside == std::path::Path::new(settings::zones::META) {
                noted.apex = apex_of(bytes);
            }
        }
    }

    /// The frozen zone that the file at `path` waits for, noted in [`Waiting::zones`].
    pub(crate) fn waits(&mut self, path: &std::path::Path) -> Option<zone::ZoneId> {
        let zone = zone_of_path(path)?;
        let frozen = if self.holds(&zone) {
            zone
        } else {
            self.moved_from(&zone)?
        };
        let held = self.held(&frozen);
        if !held.waits() {
            return None;
        }
        self.zones.insert(frozen.clone(), held);
        Some(frozen)
    }

    /// Whether a projection leaves the file at `path` as it is. `never` says that the file is not there,
    /// and that a record that reads names no write of this server to it. So the file is no edit, and no
    /// person removed what the server gave. Such a file of a stopped zone does not wait: the way out of
    /// the stop can be a thaw with the server stopped, which reads it.
    pub(crate) fn waits_in_root(&mut self, path: &std::path::Path, never: bool) -> bool {
        let Some(zone) = self.waits(path) else {
            return false;
        };
        !(never && matches!(self.held(&zone), Held::Stopped(_)))
    }

    /// The frozen zone that zone `zone`, which the revision does not hold, came from.
    fn moved_from(&mut self, zone: &zone::ZoneId) -> Option<zone::ZoneId> {
        if let Some(from) = self.moved.get(zone) {
            return from.clone();
        }
        let noted = self.new.get(zone)?.clone();
        self.moves.remove(zone);
        let mut from = self
            .sources()
            .iter()
            .find(|frozen| noted.came_from(frozen))
            .and_then(|frozen| frozen.zone.clone());
        if from.is_none() {
            // The rule of a vanished directory waits for the end of the walk, and decides nothing
            // for good before it.
            if matches!(self.walk, Some((_, false))) {
                return None;
            }
            let vanished = self.vanished();
            if let Some(first) = vanished.first() {
                from = Some(first.clone());
                self.moves.insert(zone.clone(), vanished);
            }
        }
        self.moved.insert(zone.clone(), from.clone());
        from
    }

    /// The frozen zones of the revision whose directory is gone from the configuration root: the
    /// directories that the walk of the pass did not see, or else those that are not there. A
    /// directory that cannot be looked at counts as gone, so its new zones wait. A `zone.toml`
    /// that an editor saves by a rename leaves the directory, so it moves nothing.
    fn vanished(&mut self) -> Vec<zone::ZoneId> {
        if self.vanished.is_none() {
            let root = self.manager.roots.config.path.clone();
            let frozen: Vec<zone::ZoneId> = self
                .sources()
                .iter()
                .filter_map(|source| source.zone.clone())
                .collect();
            let gone = match &self.walk {
                Some((seen, _)) => frozen
                    .into_iter()
                    .filter(|zone| !seen.contains(zone))
                    .collect(),
                None => frozen
                    .into_iter()
                    .filter(|zone| !matches!(directory_there(&root, zone), Ok(true)))
                    .collect(),
            };
            self.vanished = Some(gone);
        }
        self.vanished.clone().unwrap_or_default()
    }

    /// The directory of each frozen zone of the revision, built at the first need.
    fn sources(&mut self) -> &[Directory] {
        if self.sources.is_none() {
            let mut zones: Vec<zone::ZoneId> = self
                .files
                .keys()
                .filter_map(|path| zone_of_path(path))
                .collect();
            zones.dedup();
            let mut sources = Vec::new();
            for zone in zones {
                if !self.held(&zone).waits() {
                    continue;
                }
                let directory = std::path::Path::new(crate::ZONES_DIR).join(zone.as_str());
                let mut frozen = Directory {
                    zone: Some(zone.clone()),
                    ..Directory::default()
                };
                for (path, digest) in self.files.range(directory.clone()..) {
                    let Ok(inside) = path.strip_prefix(&directory) else {
                        break;
                    };
                    frozen.files.insert(inside.to_path_buf(), *digest);
                }
                let meta = directory.join(settings::zones::META);
                // Through held directories and bounded, so a pipe in the generation cannot hold
                // the pass and a link there leads nowhere. Found by review of the walk through held
                // directories.
                frozen.apex =
                    crate::walk::read_below(&self.directory, &meta, settings::max_bytes_of(&meta))
                        .ok()
                        .filter(|bytes| {
                            self.files.get(&meta) == Some(&crate::generation::digest_of(bytes))
                        })
                        .and_then(|bytes| apex_of(&bytes));
                sources.push(frozen);
            }
            self.sources = Some(sources);
        }
        self.sources.get_or_insert_with(Vec::new)
    }
}

/// Whether the directory of zone `zone` is in the configuration root `root`, or the error of a
/// look at it that is not "not found".
pub(crate) fn directory_there(
    root: &std::path::Path,
    zone: &zone::ZoneId,
) -> std::io::Result<bool> {
    // Through held directories, so a link at `zones` is no look into another tree.
    let relative = std::path::Path::new(crate::ZONES_DIR).join(zone.as_str());
    crate::walk::there_below(root, &relative).map_err(|refused| match refused {
        crate::walk::Refused::Io(_, error) => error,
        other => std::io::Error::other(other.into_config("zones").to_string()),
    })
}

/// The apex that the text of a `zone.toml` names, where it reads.
fn apex_of(bytes: &[u8]) -> Option<dns_proto::Name<'static>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let raw: settings::raw::Zone = toml::from_str(text).ok()?;
    dns_proto::Name::from_text(raw.name.as_deref()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::command::journal::updates::AtFilesReason;

    /// Each reason that a zone serves its files names its own way out, after the reason itself. The
    /// update for a journal that the next update makes again, the remake where no update does, the
    /// checkpoint for a listed zone with its journal, and nothing until the ledger reads. Break:
    /// name one way for two reasons.
    #[test]
    fn each_reason_at_the_files_names_its_way_out() {
        let zone = zone::ZoneId::new("example-test").unwrap();
        let ways = [
            (
                AtFilesReason::JournalMissing,
                "POST /api/zones/example-test/records",
            ),
            (
                AtFilesReason::MissingUnmarked,
                "`tadoru zone journal remake example-test`",
            ),
            (
                AtFilesReason::NotMadeWhileServed,
                "`tadoru zone journal remake example-test`",
            ),
            (
                AtFilesReason::Unmarked,
                "`tadoru zone checkpoint example-test`",
            ),
            (AtFilesReason::LedgerUnread, "once the ledger reads"),
        ];
        let named = [
            "/records",
            "journal remake",
            "zone checkpoint",
            "the ledger reads",
        ];
        for (reason, way) in ways {
            let refusal = at_files_refusal(&zone, reason, None);
            assert!(
                refusal.starts_with(&format!("it serves its files, because {reason}. ")),
                "{refusal}"
            );
            assert!(refusal.contains(way), "{reason:?}: {refusal}");
            let others = named
                .iter()
                .filter(|other| refusal.contains(*other))
                .count();
            assert_eq!(others, 1, "{reason:?} names one way: {refusal}");
            // A freeze that stands names the thaw first, and no other way.
            let frozen = Frozen {
                sequence: 3,
                serial: dns_proto::Serial::new(7),
                since: 100,
            };
            let refusal = at_files_refusal(&zone, reason, Some(frozen));
            assert!(
                refusal.contains("ends in the freeze at serial 7")
                    && refusal.contains("`tadoru zone thaw example-test`"),
                "{reason:?}: {refusal}"
            );
            assert!(
                named.iter().all(|other| !refusal.contains(*other)),
                "{reason:?}: {refusal}"
            );
        }
    }
}
