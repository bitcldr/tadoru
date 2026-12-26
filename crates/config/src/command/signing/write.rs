//! A DNS UPDATE of a zone that this server signs.
//!
//! The source and the signed version move in one turn of the applier: the new version as
//! `signed.next`, then the frame, then the row of the serial witness, then the name of the file, then
//! the publication and the ledger. The frame decides. Before it, a stop leaves a file that the next
//! start deletes. After it, the next start goes on with the same version or signs the source again.
//!
//! A client hears NOERROR only after the ledger has the end of the command, and SERVFAIL only where a
//! restart gives the zone without the update. In between it hears nothing.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dns_proto::Rcode;
use settings::live::{Live, Snapshot};
use state::JournalPlace;
use tadoru_core::{CommandId, CommandState, UnixSeconds};
use zone::journal::JournalId;
use zone::signed_file::Change;
use zone::{MoveStep, SerialScheme, Zone, ZoneId};

use super::guard::{Candidate, StartBars};
use super::renew::{End, Filed, NotRenewed, not_made, refused, waits};
use super::run::{Hands, Outcome, RunInput, SizeKey, SourceKey};
use super::turn::Turn;
use super::unsettled::{JournalWork, Open};
use super::version::{NewVersion, Sources};
use crate::command::journal::updates::{
    Append, Bound, Frame, Held, JournalEnd, UpdateDone, UpdateFailed, journal_digest,
};
use crate::command::seams::DoubtShare;
use crate::command::witness::lists::PublishedAs;
use crate::command::witness::system_time;
use crate::command::zone_files::room::Carried;
use crate::command::{Command, CommandError, ConfigManager, Locked};

#[cfg(test)]
pub(super) mod hooks;
#[cfg(not(test))]
mod hooks {
    pub(super) enum Step {
        Version,
        Frame,
        Row,
        Served,
    }

    pub(super) fn after(_: Step) {}
}

/// What the applier asks about the client of an update.
#[derive(Clone, Copy)]
pub struct Client<'a> {
    /// Whether it still waits.
    pub wanted: &'a dyn Fn() -> bool,
    /// Commit the update of a signed zone: from here on the query path does not say by itself that it
    /// failed, and its zone is in doubt until the value drops. `None` where the client heard that
    /// already, so the update writes nothing.
    pub commits: &'a dyn Fn() -> Option<DoubtShare>,
}

impl Client<'_> {
    /// The client of a change that this server makes itself: it always waits.
    pub(in crate::command) const OF_THE_SERVER: Client<'static> = Client {
        wanted: &|| true,
        commits: &|| Some(Box::new(())),
    };
}

/// An update of a signed zone, after each check that needs no signature.
pub(in crate::command) struct SignedWrite<'a> {
    pub(in crate::command) command: &'a Command,
    pub(in crate::command) published: &'a Snapshot,
    pub(in crate::command) before: &'a Zone,
    /// The records after the update, with the serial of the source moved.
    pub(in crate::command) source: Zone,
    pub(in crate::command) change: zone::Change,
    pub(in crate::command) scheme: SerialScheme,
    pub(in crate::command) journal: Bound,
    pub(in crate::command) held: Held,
    pub(in crate::command) carried: Carried,
    pub(in crate::command) now: i64,
}

/// The words of a zone whose signatures need work with no lock.
const TOO_LARGE: &str = "its signatures need more work than an update can do at once in this build";

impl From<End> for UpdateFailed {
    /// Nothing of the update is written.
    fn from(end: End) -> Self {
        let why = match end {
            End::Refused(why) => why.to_string(),
            End::Waits(why) => why,
        };
        Self::failed(format!(
            "the zone has no new signed version, so the update is not in the zone: {why}"
        ))
    }
}

impl Locked<'_> {
    /// Whether an update of `zone` goes the way of a signed zone.
    pub(in crate::command) fn is_signed(&self, zone: &Zone) -> bool {
        Candidate::Zone(zone).is_signed()
    }

    /// Whether an update of the zone `id`, which can be signed, can begin, before any read or row of
    /// it: what an earlier update owes ends first, and the facts of the zone allow a new version. A
    /// zone that is turned off passes, because the update then hears REFUSED for it.
    pub(in crate::command) fn takes_an_update(&self, id: &ZoneId) -> Result<(), UpdateFailed> {
        if let Some((_, reason)) = self.owed_barrier(id) {
            return Err(UpdateFailed::failed(reason));
        }
        let Some(live) = &self.live else {
            return Err(End::Refused(NotRenewed::NotSigned).into());
        };
        let published = live.snapshot();
        let mut zones = published.zones.iter();
        if zones.any(|zone| zone.id() == id && !zone.enabled()) {
            return Ok(());
        }
        self.end_again();
        self.settle_open(id)?;
        self.nothing_open()
            .map_err(|open| UpdateFailed::Command(open.into()))?;
        self.read_signed(live, id)?;
        Ok(())
    }

    /// Write `write` and give the clients its zone.
    pub(in crate::command) fn write_signed(
        &self,
        live: &Live,
        write: SignedWrite<'_>,
        client: Client<'_>,
    ) -> Result<UpdateDone, UpdateFailed> {
        let id = write.before.id();
        let read = self.read_signed(live, id)?;
        let is_filed = self.settle_next(&read)?;
        let keys = self.keys_of(&read)?;
        let Some(clock) = self.signing_clock.get() else {
            return Err(End::Refused(NotRenewed::ClockStopped).into());
        };
        let mut journal = match write.journal {
            Bound::Journal(journal) => journal,
            Bound::None => self.made_journal(id, write.published.revision.value())?,
        };
        let source = Arc::new(write.source);
        let digest = source.source_digest();
        let step = MoveStep {
            before: write.before.soa().serial,
            after: source.soa().serial,
            change: write.change,
        };
        let command = journal_digest(write.command);
        let (transactions, encoded) = journal
            .encode_steps(command, std::slice::from_ref(&step), write.now)
            .map_err(|(Append::Refused(reason) | Append::Io { reason, .. })| {
                UpdateFailed::failed(reason)
            })?;
        let Some((sequence, checksum)) = encoded.last() else {
            return Err(UpdateFailed::failed("the update has no transaction"));
        };
        let frame = Frame {
            sequence,
            checksum,
            command,
        };

        // Each refusal that needs no signature comes before the first one.
        let mut hands = Hands::of_a_turn();
        let turn = Turn::new(&mut hands);
        let key = SourceKey::Content(digest.octets());
        let size = SizeKey {
            source: key.clone(),
            shape: keys.shape(),
            denial: read.policy.denial(),
        };
        let too_large = || End::Waits(String::from(TOO_LARGE));
        let sizes = turn.sizes(size, &source).ok_or_else(too_large)?;
        let served = read.zone.served_count();
        Sources::takes(&keys, &read.policy, &sizes.size, served).map_err(not_made)?;
        let full = |why: String| UpdateFailed::refused(Rcode::REFUSED, why);
        sizes.takes.map_err(|error| full(error.to_string()))?;
        let room = (read.published.zones).room_for_version(id, sizes.size.records);
        room.map_err(|error| full(error.to_string()))?;
        if !self.unsettled().takes_a_row() {
            let why = "too many signed zones wait for the end of an earlier write";
            return Err(End::Waits(String::from(why)).into());
        }

        let served_until = read.zone.signature_times(system_time(self.wall_now()));
        let newest_inception = served_until.map(|times| times.newest_inception);
        let at = self.signing_time(clock, newest_inception, &[], Ok)?;
        let stops = || self.closing.load(Ordering::SeqCst) || self.admission.is_stopping();
        let input = RunInput {
            key,
            source: Arc::clone(&source),
            served: read.zone.signed().is_some().then(|| Arc::clone(&read.zone)),
            before: Some(Arc::clone(&read.zone)),
            old: None,
            row: read.row.clone(),
            keys: Arc::new(keys),
            policy: read.policy.clone(),
            scheme: write.scheme,
            is_filed,
            change: Change::Journal {
                journal: JournalId::new(journal.id()),
                sequence,
                checksum,
                command,
            },
            size: sizes.size,
        };
        let header = input.header();
        let run = turn.version(input, &at, &stops);
        let run = run.map_err(|why| End::Waits(why.to_string()))?;
        let (outcome, signed_at, room) = run.ok_or_else(too_large)?.into_parts();
        debug_assert!(!matches!(outcome, Outcome::Same), "the source moved");
        let mut version = NewVersion::of(outcome, signed_at, header, room)?;

        // The set with the version is judged before anything of the update is written.
        let zones = self
            .set_with_held(write.published, write.held, Arc::clone(&version.zone))
            .map_err(|refused| full(refused.to_string()))?;
        let compared = version.compared.take();
        let compared: Vec<_> = (compared.into_iter())
            .map(|compared| (id.clone(), compared))
            .collect();
        let (zones, emptied) = self.listed(zones, PublishedAs::Versions(&compared));
        let serve = version.serve(read.row.as_ref(), read.active.map(|active| active.value()));
        let now = UnixSeconds::new(self.wall_now());
        let refusal = self.refusal_of(std::slice::from_ref(&serve), read.active, now)?;
        if let Some(error) = refusal {
            return Err(End::Refused(NotRenewed::Store(error)).into());
        }

        // Where this file stays with no frame, the next turn has to know that the journal ends right
        // before it. A start proves that only of a journal that was there.
        let place = JournalPlace {
            journal: journal.id(),
            sequence,
        };
        let start = self.unsettled().start();
        if !start.is_some_and(|start| start.source_of(id).ends_before(place)) {
            // The last frame is not known here, and this file can have one. A prepared version of that
            // frame is then not taken as covered, and nothing more.
            let end = JournalEnd {
                sequence: journal.place().sequence,
                last: None,
            };
            let source = read.zone.source_digest();
            self.unsettled().ends_at(id, place.journal, end, source);
        }
        let file = Arc::new(self.write_next(&mut version)?);
        hooks::after(hooks::Step::Version);
        let Some(doubt) = (client.commits)() else {
            self.discard_prepared(id, (version.id, &version.made));
            return Err(UpdateFailed::failed(
                "its client heard already that it failed",
            ));
        };
        self.unsettled().doubt(&write.command.id, doubt);
        let work = JournalWork {
            version: Arc::clone(&version.zone),
            source: Arc::clone(&read.zone),
            _room: version.room.take(),
        };
        // It stands before the write, so no way out of the write loses it, a panic neither.
        self.owe(id, Some(Open::Journal(Arc::new(work))));
        let mut wrote = false;
        let appended = self.signing_time(clock, newest_inception, &[version.at], |last| {
            if !version.times.hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(super::version::NotMade::Times));
            }
            match journal.append_signed(&transactions, encoded) {
                Ok(appended) => Ok(appended),
                Err(Append::Refused(reason)) => waits(reason),
                Err(Append::Io { reason, .. }) => {
                    wrote = true;
                    waits(reason)
                }
            }
        });
        let (place, history) = match appended {
            Ok(appended) => appended,
            Err(end) if !wrote => {
                self.owe(id, None);
                self.unsettled().end_doubt(&write.command.id);
                self.discard_prepared(id, (version.id, &version.made));
                return Err(end.into());
            }
            Err(end) => return Err(not_known(id, "its frame", end)),
        };
        hooks::after(hooks::Step::Frame);
        let served = self.on_store(read.active, |store, basis| {
            store.serve_signed(std::slice::from_ref(&serve), basis, now)
        });
        if let Err(error) = served {
            return Err(not_known(id, "its row", error.into()));
        }
        hooks::after(hooks::Step::Row);
        // The version serves in each case, because its row names it. A file that is lost or waits for
        // its name is open work, which the next renewal ends.
        let filed = self.rename_next(&version.zone, &file);
        if matches!(filed, Ok(Filed::Named | Filed::Waits)) {
            self.renewal_marks.found(id);
        }
        let is_named = matches!(filed, Ok(Filed::Named));
        self.serve_append(
            live,
            id,
            zones,
            (&journal, write.published.revision.value()),
            (place, history),
            write.carried,
            None,
        );
        emptied.log(*self);
        hooks::after(hooks::Step::Served);
        let end = JournalEnd {
            sequence,
            last: Some(frame),
        };
        self.unsettled().ends_at(id, journal.id(), end, digest);
        self.owe(id, (!is_named).then(|| Open::Rename(Arc::clone(&file))));
        self.end_update(write.command, place, write.now)?;
        tracing::debug!(
            zone = id.as_str(),
            serial = version.id.serial.value(),
            "an update of a signed zone serves"
        );
        Ok(UpdateDone::Applied)
    }

    /// Give the ledger the end of an update that is served, with a second try. Where it does not take
    /// it, the next turn ends the command by its frame, which the version has.
    fn end_update(
        &self,
        command: &Command,
        place: JournalPlace,
        now: i64,
    ) -> Result<(), UpdateFailed> {
        let (id, now) = (&command.id, UnixSeconds::new(now));
        let activated = CommandState::Activated;
        let finished = || (self.control).finish_in_journals(id, activated, None, now, &[place]);
        let Err(error) = finished().or_else(|_| finished()) else {
            self.unsettled().end_doubt(id);
            return Ok(());
        };
        self.unsettled().ends_again(true);
        // The next start then reads a journal that lost its end as lost.
        let highest = self.control.record_highest(place);
        let highest = highest.map_or_else(|error| error.to_string(), |()| String::from("written"));
        Err(UpdateFailed::NotKnown {
            reason: format!(
                "the update is served, and the ledger did not take its end: {error}. The place of its \
                 frame: {highest}"
            ),
        })
    }
}

/// A write of the update has no known end, so its client gets no answer.
fn not_known(id: &ZoneId, what: &str, end: End) -> UpdateFailed {
    let why = match end {
        End::Refused(why) => why.to_string(),
        End::Waits(why) => why,
    };
    UpdateFailed::NotKnown {
        reason: format!(
            "the server does not know whether the disk has {what}, so no update of zone {id} gets an \
             answer until a restart: {why}. Make sure that the disk is healthy, then restart the \
             server"
        ),
    }
}

impl ConfigManager {
    /// `failed`, as the client of an update of zone `id` can hear it. While the result of an earlier
    /// update is not known, this one can be the same one again. So the client gets no answer in the
    /// place of one that says that nothing took effect. With `was_in_doubt`, the zone was in doubt as
    /// this update came, which counts too.
    pub(in crate::command) fn doubted(
        &self,
        id: &ZoneId,
        failed: UpdateFailed,
        was_in_doubt: bool,
    ) -> UpdateFailed {
        let says_nothing_happened = match failed {
            UpdateFailed::Abandoned | UpdateFailed::NotKnown { .. } => false,
            UpdateFailed::Frozen { .. } => true,
            _ => failed.rcode() == Rcode::SERVFAIL,
        };
        match says_nothing_happened && (was_in_doubt || self.is_in_doubt(id)) {
            true => UpdateFailed::NotKnown {
                reason: format!("an earlier update of zone {id} is not settled: {failed}"),
            },
            false => failed,
        }
    }

    /// Whether the result of an update of zone `id` is not known.
    pub(in crate::command) fn is_in_doubt(&self, id: &ZoneId) -> bool {
        let queue = self.updates_waiting.as_ref();
        queue.is_some_and(|queue| queue.in_doubt(id))
    }
}

impl Locked<'_> {
    /// Put each signed zone in doubt for each of `updates`, the updates that the start leaves with no
    /// result: the client of one can send it again. Where the ledger does not say the zones of one,
    /// or gives none, each signed zone is in doubt for it.
    pub(in crate::command) fn doubt_at_start(
        &self,
        updates: &[CommandId],
        bars: &StartBars<'_>,
    ) -> Result<(), CommandError> {
        let Some(queue) = &self.updates_waiting else {
            return Ok(());
        };
        for command in updates {
            // An update always names its zone, so an empty list is a damaged ledger. The doubt then
            // stays until the recovery of a later start ends the command, which is the safe side.
            let zones = match self.control.zones_of(command) {
                Ok(zones) if !zones.is_empty() => zones,
                _ => self.zones_of_the_running_revision()?,
            };
            let zones = zones.iter().filter_map(|zone| ZoneId::new(zone).ok());
            let doubts: Vec<DoubtShare> = zones
                .filter(|zone| bars.of(zone).is_some())
                .map(|zone| queue.doubt(&zone))
                .collect();
            if !doubts.is_empty() {
                self.unsettled().doubt(command, Box::new(doubts));
            }
        }
        Ok(())
    }

    fn zones_of_the_running_revision(&self) -> Result<Vec<String>, CommandError> {
        let running = self.generations.current()?;
        let record = match running {
            Some(revision) => self.recorded_generation(revision)?,
            None => None,
        };
        let files = record.map(|record| record.manifest).unwrap_or_default();
        let zones: BTreeSet<String> = (files.iter())
            .filter_map(|file| file.path.strip_prefix(crate::ZONES_DIR).ok())
            .filter_map(|path| Some(path.iter().next()?.to_str()?.to_owned()))
            .collect();
        Ok(zones.into_iter().collect())
    }
}
