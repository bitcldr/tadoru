//! New signatures for a zone that this server signs.
//!
//! A renewal makes a version of the records that the zone has now, writes it as `signed.next`,
//! moves the row of the serial witness to it, and then publishes it. The write of the row is what
//! commits the version. A cut before it leaves a file that no fact names, and the next start deletes
//! that file. A cut after it leaves a version that the next start serves.
//!
//! The run holds no lock. Then one turn holds the lock of the applier from its first read to its
//! publication, and it takes the version only where the zone, its row and its key are the ones of the
//! run. No query waits for either.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dns_proto::Serial;
use settings::live::{Live, Snapshot};
use state::{JournalPlace, SignedServe, StoreError, WitnessRow};
use tadoru_core::{Revision, UnixSeconds};
use zone::signed_file::{Change, FailureClass, Header, Made, VersionId};
use zone::{Compared, SigningPolicy, Zone, ZoneId, Zones};
use zone_store::signed_zones::{
    PlaceError, PlacedError, PrepareError, SealError, SettleError, Settled, SignedUnread, Which,
    discard_next, place, prepare, read, read_header, seal, set_aside, settle, settle_placed,
};
use zone_store::zone_clock::{Ask, Moment, NoSigning, SharedClock, SigningTime};

use super::admission::{Asker, NoPass};
use super::guard::Candidate;
use super::published::Published;
use super::run::{
    Attempt, Hands, NotRun, Outcome, RunFile, RunInput, Same, SizeKey, SourceKey, TurnBudget,
    Turned,
};
use super::serial_room::Signs;
use super::start::{header_of, is_on, is_refusal, names};
use super::turn::{Ended, Turn};
use super::unsettled::{Open, RowWork};
use super::version::{NamedFile, NewVersion, NotMade, Sources};
use super::walk::Waits;
use crate::command::applying::Purpose;
use crate::command::copies::served_zone;
use crate::command::journal::updates::{Frame, Source};
use crate::command::witness::lists::PublishedAs;
use crate::command::witness::{apex_key, system_time};
use crate::command::{
    CommandError, ConfigManager, KeyFileFault, Locked, Payload, ZonesHandle, touched_paths_of,
};

#[cfg(test)]
pub(super) mod hooks;
/// The body of the hook in a build that is no test.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn before_settle() -> Option<zone_store::signed_zones::SettleError> {
        None
    }
}

/// How a renewal ended.
#[derive(Debug)]
pub enum Renewed {
    /// No signature is due and no record changed, so the zone serves what it served.
    Same,
    /// The zone serves a new version with this serial.
    Moved { serial: Serial },
    /// There is no new version, and the zone serves what it served.
    Refused(NotRenewed),
    /// A write or a read did not end, with why. The zone serves what it served, and a later call
    /// goes on.
    Waits(String),
    /// Too many changes wait for a signature, or the zone changed under each run.
    Busy,
    /// The file of the new version was lost before the version was served. The zone serves what it
    /// served, and it needs another renewal now.
    Lost,
}

/// Why there is no new version of a zone.
#[derive(Debug, thiserror::Error)]
pub enum NotRenewed {
    #[error("no zone of this id with a signing policy runs")]
    NotSigned,
    #[error("the zone is stopped: {0}")]
    Stopped(Arc<str>),
    #[error("the facts of its signing are lost, or a change of its signing did not end")]
    NotSettled,
    #[error("the zone has no key file")]
    NoKeys,
    #[error("its key file does not read: {0}")]
    Keys(KeyFileFault),
    /// Another key file stands than the one that the zone was last served with.
    #[error("its key file is not the one that the zone was last served with")]
    KeyChanged,
    #[error("{0}")]
    Clock(NoSigning),
    /// The clock of the zones stopped with the server, or after a panic.
    #[error("the clock of the zones does not run")]
    ClockStopped,
    /// What the clock said at the start of a run.
    #[error("{0}")]
    NoTime(String),
    #[error("the set of zones has no room for the signed zone: {0}")]
    NoRoom(String),
    #[error("{0}")]
    NotMade(#[from] NotMade),
    #[error("the signed zone does not fit into the set of zones: {0}")]
    NotTaken(String),
    /// The parent zone can have a DS record of an earlier signing.
    #[error("{0}")]
    OldDs(String),
    /// The serial of a zone with no signature leaves too few for its later versions.
    #[error("{0}")]
    NoSerials(String),
    #[error("{0}")]
    File(String),
    /// The store holds something of the zone that does not allow the version. It wrote nothing.
    #[error("{0}")]
    Store(StoreError),
}

/// Why a step gave nothing more to do.
pub(super) enum End {
    Refused(NotRenewed),
    Waits(String),
}

impl End {
    pub(super) fn why(self) -> String {
        match self {
            Self::Refused(why) => why.to_string(),
            Self::Waits(why) => why,
        }
    }
}

impl<T: Into<Waits>> From<T> for End {
    fn from(error: T) -> Self {
        let Waits(why) = error.into();
        Self::Waits(why)
    }
}

pub(super) fn refused<T>(why: NotRenewed) -> Result<T, End> {
    Err(End::Refused(why))
}

pub(super) fn waits<T>(why: impl Into<String>) -> Result<T, End> {
    Err(End::Waits(why.into()))
}

/// Where the file of a version stands that its row names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Filed {
    /// It has the name of the committed one.
    Named,
    /// The rename waits, and a later try can do it.
    Waits,
    /// No name has it, or it is damaged.
    Lost,
}

/// Whether the store refused a serve before it wrote anything. A basis that is stale is found
/// before the commit, as each refusal is.
pub(super) fn wrote_nothing(error: &StoreError) -> bool {
    is_refusal(error) || matches!(error, StoreError::SigningStale { .. })
}

/// What a run read of its zone.
pub(super) struct Read {
    pub(super) published: Arc<Snapshot>,
    /// The zone with its records. A generation puts the zone here that it brings.
    pub(super) zone: Arc<Zone>,
    pub(super) policy: SigningPolicy,
    pub(super) row: Option<WitnessRow>,
    /// The revision that the pointer names, which is the one that serves.
    pub(super) active: Option<Revision>,
}

impl ZonesHandle<'_> {
    /// Give the signed zone `id` the signatures that are due by `clock`, and publish them. Where no
    /// signature is due, it writes nothing. It first ends what an earlier call left open. It signs
    /// and writes on the thread of its caller, so an async caller takes a blocking one.
    pub fn renew_signatures(self, id: &ZoneId, clock: &SharedClock) -> Renewed {
        let manager = self.manager;
        let mut renewal = Renewal { manager, id, clock };
        let runner = manager.runner(TurnBudget::RENEWAL);
        let ended = runner.with_runs(Asker::Renewal, &mut renewal);
        manager.free_versions();
        match ended {
            Ok(renewed) => renewed,
            Err(Ended::Own(End::Refused(why))) => Renewed::Refused(why),
            Err(Ended::Own(End::Waits(why))) => Renewed::Waits(why),
            Err(Ended::NotRun(NotRun::NoTime { why, .. })) => {
                Renewed::Refused(NotRenewed::NoTime(why))
            }
            Err(Ended::NotRun(NotRun::NoPass(NoPass::Busy))) => Renewed::Busy,
            Err(Ended::NotRun(error)) => Renewed::Waits(error.to_string()),
        }
    }

    /// Try again what an earlier renewal left open: a write of a row with no known end, a file that
    /// waits for its name, and the end of a command that the ledger did not take. It makes no
    /// version. The zones that it gives lost the file of a version that their row names, so each one
    /// needs [`Self::renew_signatures`] now. It names such a zone until a new version is there.
    #[must_use]
    pub fn settle_signed_versions(self) -> Vec<ZoneId> {
        let Ok(applying) = self.manager.hold_for(Purpose::Write) else {
            // The next call or the next start tries it.
            return Vec::new();
        };
        applying.locked().settle_versions()
    }
}

impl Locked<'_> {
    /// [`ZonesHandle::settle_signed_versions`] under the lock that `self` holds.
    pub(super) fn settle_versions(&self) -> Vec<ZoneId> {
        for id in self.owing() {
            match self.settle_open(&id) {
                Ok(()) | Err(End::Refused(_)) => {}
                Err(End::Waits(why)) => tracing::warn!(
                    zone = id.as_str(),
                    why,
                    "a write of a signed version still waits"
                ),
            }
        }
        self.end_again();
        // A try writes, so none runs beside a change of signed zones, as for a generation.
        if self.nothing_open().is_ok() {
            for id in self.owed_results() {
                let _tried = self.try_owed(&id, &|| self.wall_now());
            }
        }
        self.renewal_marks.lost().iter().cloned().collect()
    }
}

/// A renewal in turns. Its run never holds the lock, however small the zone is.
struct Renewal<'m> {
    manager: &'m ConfigManager,
    id: &'m ZoneId,
    clock: &'m SharedClock,
}

impl Attempt for Renewal<'_> {
    type Done = Renewed;
    type Error = Ended<End>;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<Renewed>, Self::Error> {
        let applier = &self.manager.applier;
        let runner = self.manager.runner(TurnBudget::RENEWAL);
        let guard = runner.hold_until(self.until(), applier);
        let guard = guard.map_err(NotRun::from)?;
        let applying = match self.manager.hold_by(guard, Purpose::Write) {
            Ok(applying) => applying,
            Err(shut) => {
                let error = CommandError::from(shut);
                return Ok(Turned::Done(Renewed::Waits(error.logged().to_string())));
            }
        };
        let turn = Turn::new(hands);
        let renewed = applying.locked().renew(self.id, self.clock, &turn);
        match (renewed.map_err(Ended::Own)?, turn.into_asked()) {
            (Some(renewed), _) => Ok(Turned::Done(renewed)),
            (None, Some(asked)) => Ok(asked),
            (None, None) => Err(NotRun::from(NoPass::Busy).into()),
        }
    }

    fn time(&mut self, input: &RunInput) -> Result<SigningTime, Self::Error> {
        super::turn::hooks::run_begins(self.manager);
        let time = self.manager.time_of_run(self.clock, input);
        time.map_err(Ended::NotRun)
    }
}

impl Locked<'_> {
    /// One turn of a renewal. `None` where it asks for work with no lock.
    fn renew(
        &self,
        id: &ZoneId,
        clock: &SharedClock,
        turn: &Turn<'_>,
    ) -> Result<Option<Renewed>, End> {
        let Some(live) = &self.live else {
            return refused(NotRenewed::NotSigned);
        };
        // The result of a change of signed zones can still name a file of the zone.
        if let Err(open) = self.nothing_open() {
            return waits(CommandError::from(open).logged().to_string());
        }
        // A version that is lost is no obstacle: the new one is made on its row.
        self.settle_open(id)?;
        self.end_again();
        let read = self.read_signed(live, id)?;
        self.may_sign_first(&read.zone, Signs::Server, None)?;
        let is_filed = self.settle_next(&read)?;
        let keys = self.keys_of(&read)?;

        let zone = &read.zone;
        let served_until = zone.signature_times(system_time(self.wall_now()));
        let newest_inception = served_until.map(|times| times.newest_inception);
        let at = self.signing_time(clock, newest_inception, &[], Ok)?;
        let key = SourceKey::Served(Same::of(zone));
        let size = SizeKey {
            source: key.clone(),
            shape: keys.shape(),
            denial: read.policy.denial(),
        };
        let Some(sizes) = turn.sizes(size, zone) else {
            return Ok(None);
        };
        let size = sizes.size;
        // No count of records refuses new signatures for a zone that serves.
        Sources::takes(&keys, &read.policy, &size, usize::MAX).map_err(not_made)?;
        sizes.takes.map_err(|error| not_made(error.into()))?;
        // Each refusal that needs no signature comes before the first one.
        let room = read.published.zones.room_for_version(id, size.records);
        if let Err(error) = room {
            return refused(NotRenewed::NoRoom(error.to_string()));
        }
        if !self.unsettled().takes_a_row() {
            return waits("too many signed zones wait for the write of their row");
        }
        let stops = || self.closing.load(Ordering::SeqCst) || self.admission.is_stopping();
        let input = RunInput {
            key,
            source: Arc::clone(zone),
            served: zone.signed().is_some().then(|| Arc::clone(zone)),
            before: Some(Arc::clone(zone)),
            old: None,
            row: read.row.clone(),
            keys: Arc::new(keys),
            policy: read.policy.clone(),
            scheme: zone
                .overrides()
                .serial()
                .unwrap_or_else(|| read.published.server.zone_defaults().serial()),
            is_filed,
            asked: None,
            change: Change::Renewal,
            size,
        };
        let header = input.header();
        let run = match turn.version(input, &at, &stops) {
            Ok(Some(run)) => run,
            Ok(None) => return Ok(None),
            Err(why) => return waits(why.to_string()),
        };
        let (outcome, signed_at, room) = run.into_parts();
        if matches!(outcome, Outcome::Same) {
            // Only a zone whose version has its file gets this answer.
            self.renewal_marks.found(id);
            return Ok(Some(Renewed::Same));
        }
        let mut version = NewVersion::of(outcome, signed_at, header, room)?;
        // Judged before the file and the row, so no version is committed that cannot serve.
        let set = self.set_of(&read.published, &version.zone);
        let set = set.map_err(|error| End::Refused(NotRenewed::NotTaken(error)))?;

        let file = Arc::new(self.write_next(&mut version)?);
        let serve = version.serve(read.row.as_ref(), read.active.map(Revision::value));
        let work = Arc::new(RowWork {
            version: Arc::clone(&version.zone),
            file: Arc::clone(&file),
            base: read.row.clone(),
            source: Arc::clone(zone),
            before: version.before.take().map(|(_, octets)| octets),
            _room: version.room.take(),
        });
        self.commit(&version, serve, &work, (clock, newest_inception))?;
        let serial = version.id.serial;
        let compared = version.compared.take();
        if self.put_in_force(live, set, (&version.zone, &file), compared)? == Filed::Lost {
            return Ok(Some(Renewed::Lost));
        }
        self.renewal_marks.found(id);
        if let Some(octets) = work.before {
            self.retire((Arc::clone(zone), octets));
        }
        tracing::info!(
            zone = id.as_str(),
            serial = serial.value(),
            "a signed zone has new signatures"
        );
        Ok(Some(Renewed::Moved { serial }))
    }

    /// The zone `id` as it serves, with its row and its policy, where nothing holds it.
    pub(super) fn read_signed(&self, live: &Live, id: &ZoneId) -> Result<Read, End> {
        let published = live.snapshot();
        let Some(zone) = shared(&published, id).filter(|zone| Candidate::Zone(zone).is_signed())
        else {
            return refused(NotRenewed::NotSigned);
        };
        let Some(policy) = zone.overrides().signing().cloned() else {
            return refused(NotRenewed::NotSigned);
        };
        if let Some(reason) = zone.explicit_stop() {
            return refused(NotRenewed::Stopped(Arc::from(reason)));
        }
        let active = self.generations.current()?;
        if active != Some(published.revision) {
            return waits("another revision serves than the one that the pointer names");
        }
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return waits("the serial witness is not open");
        };
        if held.is_behind() {
            return waits("the rows of the serial witness were not read after their last write");
        }
        let protected = held.protected();
        if !protected.knows_each_name() || !protected.is_settled(zone.apex()) {
            return refused(NotRenewed::NotSettled);
        }
        let row = held.row_at(&apex_key(zone.apex())).cloned();
        Ok(Read {
            zone: Arc::clone(zone),
            policy,
            row,
            active,
            published: Arc::clone(&published),
        })
    }

    /// The key file of the zone, where it is the one that the zone was last served with.
    pub(super) fn keys_of(&self, read: &Read) -> Result<signer::KeyFile, End> {
        let Some(open) = &self.key_files else {
            return refused(NotRenewed::NoKeys);
        };
        let fault = |fault| End::Refused(NotRenewed::Keys(fault));
        let files = open().map_err(fault)?;
        let (id, apex) = (read.zone.id(), read.zone.apex());
        let Some(keys) = files.read(id, apex).map_err(fault)? else {
            return refused(NotRenewed::NoKeys);
        };
        let held = self.witness_lock();
        let served = held.as_ref().map(|held| held.protected().served_key(apex));
        drop(held);
        match served.flatten() {
            Some(served) if served != keys.identity() => refused(NotRenewed::KeyChanged),
            _ => {
                self.refuse_ended_key((id, apex), keys.identity())?;
                Ok(keys)
            }
        }
    }

    /// Ask `clock` for a time of a signature and run `f` with it under the lock of the clock.
    pub(super) fn signing_time<T>(
        &self,
        clock: &SharedClock,
        newest_inception: Option<std::time::SystemTime>,
        since: &[SigningTime],
        f: impl FnOnce(SigningTime) -> Result<T, End>,
    ) -> Result<T, End> {
        self.signing_moment(clock, newest_inception, since, |at, _| f(at))
    }

    /// [`Self::signing_time`], where `f` also gets all that the clock says at that moment.
    pub(super) fn signing_moment<T>(
        &self,
        clock: &SharedClock,
        newest_inception: Option<std::time::SystemTime>,
        since: &[SigningTime],
        f: impl FnOnce(SigningTime, &Moment) -> Result<T, End>,
    ) -> Result<T, End> {
        let ask = Ask {
            newest_inception,
            since,
        };
        let done = clock.with_signing_time(ask, |moment| match moment.signing {
            Ok(at) => f(at, &moment),
            Err(why) => refused(NotRenewed::Clock(why)),
        });
        done.unwrap_or_else(|_| refused(NotRenewed::ClockStopped))
    }

    /// End what stands at `signed.next` before a new version takes the name, and say whether
    /// `signed.zone` is the version of the row.
    pub(super) fn settle_next(&self, read: &Read) -> Result<bool, End> {
        self.settle_next_where(read, |id| Ok(self.may_act(&read.published, id)?.is_some()))
    }

    /// [`Self::settle_next`], where `may` says after the proof of the row whether the facts of the
    /// signing let a file of the zone change.
    pub(super) fn settle_next_where(
        &self,
        read: &Read,
        may: impl FnOnce(&ZoneId) -> Result<bool, End>,
    ) -> Result<bool, End> {
        let root = &self.roots.state.path;
        let (id, apex) = (read.zone.id(), read.zone.apex());
        let next = match header_of(root, &read.zone, Which::Next) {
            Ok(next) => next,
            Err(error) => match error.class() {
                FailureClass::Damaged => {
                    self.generations.sync_pointer()?;
                    self.put_aside(id, Which::Next)?;
                    None
                }
                FailureClass::Foreign => {
                    return refused(NotRenewed::File(format!(
                        "the prepared version of the zone is one of another build or another zone, \
                         so it stays: {error}. Move the file {} out of the directory of the zone",
                        Which::Next.name()
                    )));
                }
                FailureClass::Temporary => return Err(error.into()),
            },
        };
        if let Some(header) = next {
            let row = self.proven_row(apex, read.active)?;
            if !same_row(row.as_ref(), read.row.as_ref()) {
                return waits("the row of the zone changed while its files were read");
            }
            // The proof read the facts of the signing again.
            if !may(id)? {
                return refused(NotRenewed::NotSettled);
            }
            if names(row.as_ref(), &header) {
                match settle(root, id, apex, &header) {
                    Ok(Settled::Renamed(_)) => {}
                    // What stands at `signed.next` is a copy of it, or a damaged one.
                    Ok(Settled::Already(_)) => {
                        discard_next(root, id).map_err(SignedUnread::from)?;
                    }
                    Err(SettleError::NoCandidate) => self.lose(id, apex)?,
                    Err(error) => return waits(error.to_string()),
                }
            } else if matches!(
                header.made().change,
                Change::Renewal | Change::Release { .. }
            ) {
                // Each of the two commits by its row alone, and nothing waits for this one.
                discard_next(root, id).map_err(SignedUnread::from)?;
            } else if self.is_covered(id, &header, row.as_ref()) {
                // The new version has the frame that this one was made for.
                discard_next(root, id).map_err(SignedUnread::from)?;
            } else if self.has_no_frame(id, &header) {
                // An update wrote it and ended before its frame.
                discard_next(root, id).map_err(SignedUnread::from)?;
            } else {
                return waits("a prepared version of another change stands beside the zone");
            }
        }
        match header_of(root, &read.zone, Which::Committed) {
            Ok(header) => Ok(header.is_some_and(|header| names(read.row.as_ref(), &header))),
            Err(error) if error.class() == FailureClass::Damaged => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether `header` is a version of the last frame that the start proved, made on `row`. The
    /// zone in memory has that frame.
    fn is_covered(&self, id: &ZoneId, header: &Header, row: Option<&WitnessRow>) -> bool {
        let start = self.unsettled().start();
        let source = start.as_ref().map(|start| start.source_of(id));
        let Some(Source::Accepted { journal, end, .. }) = source else {
            return false;
        };
        let last = end.last.map(|last| (*journal, last));
        last.is_some() && Frame::of(&header.made().change) == last && is_on(row, header)
    }

    /// Whether the frame that `header` was made for is in no journal: the journal of the zone ends
    /// right before it. No update of the zone is open here, so none can have written it since.
    fn has_no_frame(&self, id: &ZoneId, header: &Header) -> bool {
        let Some((journal, frame)) = Frame::of(&header.made().change) else {
            return false;
        };
        let place = JournalPlace {
            journal,
            sequence: frame.sequence,
        };
        let start = self.unsettled().start();
        start.is_some_and(|start| start.source_of(id).ends_before(place))
    }

    /// The row at `apex` as a power cut leaves it, with a pointer that a power cut leaves too.
    pub(super) fn proven_row(
        &self,
        apex: &dns_proto::Name<'_>,
        active: Option<Revision>,
    ) -> Result<Option<WitnessRow>, End> {
        self.generations.sync_pointer()?;
        let now = UnixSeconds::new(self.wall_now());
        let keys = [apex_key(apex)];
        let rows = self.on_store(active, |store, basis| store.prove_rows(&keys, basis, now))?;
        Ok(rows.into_iter().next().flatten())
    }

    /// Say what the zone `id` owes now, and leave the room of each version that waits for its row.
    pub(super) fn owe(&self, id: &ZoneId, open: Option<Open>) {
        self.unsettled().put(id, open);
        self.leave_room_but(None);
    }

    /// Leave room in each set for the versions that wait for their row, but for the one of `but`.
    pub(super) fn leave_room_but(&self, but: Option<&ZoneId>) {
        if let Some(live) = &self.live {
            let records = self.unsettled().records_but(but);
            live.record_reserve().set_pending(records);
        }
    }

    /// End each command and each change of records that the version of the zone `id` serves now. Its
    /// source has every frame that the start proved.
    pub(super) fn end_what_serves(&self, live: &Live) {
        let Some(start) = self.unsettled().start() else {
            return;
        };
        // What fails below says so again.
        self.unsettled().ends_again(false);
        let snapshot = live.snapshot();
        let published = Published::of(&start, &snapshot.zones);
        let revision = snapshot.revision.value();
        // A zone that this stops says so in its own log line, and stays stopped.
        self.settle_recovering(&start, revision, &published);
        self.end_commands(&published, None, UnixSeconds::new(self.wall_now()));
    }

    /// Try again the end of each command that the ledger did not take.
    pub(super) fn end_again(&self) {
        for (id, late) in self.unsettled().lates() {
            let _ = self.give_end(&id, &late.command, late.end, self.wall_now());
        }
        if let Some(live) = self.live.as_ref().filter(|_| self.unsettled().has_ends()) {
            self.end_what_serves(live);
        }
    }

    /// The set of `published` with `version` in it.
    pub(super) fn set_of(
        &self,
        published: &Snapshot,
        version: &Arc<Zone>,
    ) -> Result<Zones, String> {
        self.checked(published, &published.zones, vec![Arc::clone(version)])
    }

    /// Write `version` as `signed.next`, and make the pointer durable that its row will stand
    /// beside. Where a step fails, the file of this call goes, and no other one.
    pub(super) fn write_next(&self, version: &mut NewVersion) -> Result<NamedFile, End> {
        let root = &self.roots.state.path;
        let id = version.zone.id();
        let own = (version.id, &version.made);
        let written = match version.file.take() {
            None => return waits("the version has its file already"),
            Some(RunFile::Memory(encoded)) => {
                let header = prepare(root, id, &encoded, &version.made);
                header.map(|header| NamedFile {
                    header,
                    placed: None,
                })
            }
            Some(RunFile::Staged(staged)) => match seal(staged, &version.made) {
                Ok(sealed) => place(sealed).map(|placed| NamedFile {
                    header: placed.header().clone(),
                    placed: Some(placed),
                }),
                Err(SealError::Prepare(error)) => Err(error),
                // The turn compared the length before its first write.
                Err(error @ SealError::OtherLength { .. }) => return waits(error.to_string()),
            },
        };
        let file = match written {
            Ok(file) => file,
            Err(error) => {
                if !matches!(error, PrepareError::NextStands(_)) {
                    self.discard_prepared(id, own);
                }
                return refused(NotRenewed::File(error.to_string()));
            }
        };
        if let Err(error) = self.generations.sync_pointer() {
            self.discard_prepared(id, own);
            return Err(error.into());
        }
        Ok(file)
    }

    /// Move the row of the zone to `version`, inside one look at the clock. Where nothing was
    /// written, the file of this call goes. Where the end of the write is not known, the zone owes it.
    fn commit(
        &self,
        version: &NewVersion,
        serve: SignedServe,
        work: &Arc<RowWork>,
        (clock, newest_inception): (&SharedClock, Option<std::time::SystemTime>),
    ) -> Result<(), End> {
        let id = version.zone.id();
        let active = serve.judged_in.map(Revision::new);
        let now = UnixSeconds::new(self.wall_now());
        // It stands before the write, so no way out of the write loses it.
        self.owe(id, Some(Open::Row(Arc::clone(work))));
        let mut wrote = false;
        let since = [version.at];
        let done = self.signing_time(clock, newest_inception, &since, |last| {
            if !version.times.hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(NotMade::Times));
            }
            let serves = std::slice::from_ref(&serve);
            match self.on_store(active, |store, basis| {
                store.serve_signed(serves, basis, now)
            }) {
                Ok(_) => Ok(()),
                Err(error) if wrote_nothing(&error) => refused(NotRenewed::Store(error)),
                Err(error) => {
                    wrote = true;
                    Err(error.into())
                }
            }
        });
        if done.is_err() && !wrote {
            self.owe(id, None);
            self.discard_prepared(id, (version.id, &version.made));
        }
        done
    }

    /// Delete the prepared version of the zone `id` where it is the one of this call. A file that
    /// stays blocks nothing: no row names it, so the next renewal or the next start deletes it.
    pub(super) fn discard_prepared(&self, id: &ZoneId, (version, made): (VersionId, &Made)) {
        let root = &self.roots.state.path;
        let gone = read_header(root, id, Which::Next).and_then(|header| {
            let is_own = |header: &Header| header.version() == version && header.made() == made;
            match header.as_ref().is_none_or(is_own) {
                true => discard_next(root, id)
                    .map(|_| ())
                    .map_err(SignedUnread::from),
                false => Ok(()),
            }
        });
        if let Err(error) = gone {
            tracing::warn!(
                zone = id.as_str(),
                error = error.to_string(),
                "the prepared version of a renewal that ended waits for its cleanup"
            );
        }
    }

    /// Give `version`, whose row names it, the name of the committed one, and publish `set`, which
    /// holds it. The version serves also where the rename waits. Where its file is lost, nothing is
    /// published, because a restart would have no version for the row. The work of the row stays
    /// until the publication is done, so a later try finds it where the publication stops halfway.
    fn put_in_force(
        &self,
        live: &Live,
        set: Zones,
        (version, file): (&Arc<Zone>, &Arc<NamedFile>),
        compared: Option<Compared>,
    ) -> Result<Filed, End> {
        let id = version.id();
        let filed = self.rename_next(version, file)?;
        if filed == Filed::Lost {
            self.owe(id, None);
            return Ok(filed);
        }
        let compared: Vec<_> = (compared.into_iter())
            .map(|compared| (id.clone(), compared))
            .collect();
        let (zones, emptied) = self.listed(set, PublishedAs::Versions(&compared, &[]));
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        self.renewal_marks.found(id);
        let open = (filed == Filed::Waits).then(|| Open::Rename(Arc::clone(file)));
        self.owe(id, open);
        emptied.log(*self);
        self.end_what_serves(live);
        Ok(filed)
    }

    /// Give the version of `file` the name of the committed one. Where this process holds the file, no
    /// step reads its body.
    pub(super) fn rename_next(&self, zone: &Zone, file: &NamedFile) -> Result<Filed, End> {
        let whole = || {
            let root = &self.roots.state.path;
            settle(root, zone.id(), zone.apex(), &file.header).map(|_| ())
        };
        let settled = match (hooks::before_settle(), &file.placed) {
            (Some(error), _) => Err(error),
            (None, None) => whole(),
            (None, Some(placed)) => match settle_placed(placed) {
                Ok(()) => Ok(()),
                // The body says what stands there.
                Err(PlacedError::NotThisFile) => whole(),
                Err(PlacedError::Settle(error)) => Err(error),
            },
        };
        let error = match settled {
            Ok(_) => return Ok(Filed::Named),
            Err(SettleError::NoCandidate) => {
                self.lose(zone.id(), zone.apex())?;
                return Ok(Filed::Lost);
            }
            // Another file took the name, so it is not known whether the version has one.
            Err(error @ SettleError::Place(PlaceError::Changed(_))) => {
                return waits(error.to_string());
            }
            Err(error) => error,
        };
        tracing::warn!(
            zone = zone.id().as_str(),
            error = error.to_string(),
            "the file of a signed version waits for its name"
        );
        Ok(Filed::Waits)
    }

    /// The version that the row of the zone `id` names is lost. Each damaged file of the zone goes
    /// aside, so none counts as its version, and the pointer is durable before this runs. The zone
    /// then needs a renewal, whatever fails after this.
    pub(super) fn lose(&self, id: &ZoneId, apex: &dns_proto::Name<'_>) -> Result<(), End> {
        for which in [Which::Next, Which::Committed] {
            let found = read(&self.roots.state.path, id, apex, which);
            if found.is_err_and(|error| error.class() == FailureClass::Damaged) {
                self.put_aside(id, which)?;
            }
        }
        self.renewal_marks.lose(id);
        tracing::warn!(
            zone = id.as_str(),
            "the file of the signed version that the serial witness names is gone or damaged, so \
             the next renewal makes a new version"
        );
        Ok(())
    }

    fn put_aside(&self, id: &ZoneId, which: Which) -> Result<(), End> {
        set_aside(&self.roots.state.path, id, which).map_err(SignedUnread::from)?;
        tracing::error!(
            zone = id.as_str(),
            file = which.name(),
            "a signed version of a zone is damaged, so it went aside"
        );
        Ok(())
    }

    /// The zone `id` of `published`, where the facts that were read last let a file or a publication
    /// of it change. A hold, a stop or the end of the zone takes the open work away. Its files stay,
    /// for the start or the change that ends the hold.
    fn may_act(&self, published: &Snapshot, id: &ZoneId) -> Result<Option<Arc<Zone>>, End> {
        let why = match shared(published, id) {
            None => "the zone is gone",
            Some(zone) if zone.explicit_stop().is_some() => "the zone is stopped",
            Some(zone) => {
                let held = self.witness_lock();
                let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
                    return waits("the facts of the signing were not read after their last write");
                };
                let protected = held.protected();
                if protected.knows_each_name() && protected.is_settled(zone.apex()) {
                    return Ok(Some(Arc::clone(zone)));
                }
                "the zone is held, or a change of its signing did not end"
            }
        };
        tracing::warn!(
            zone = id.as_str(),
            why,
            "the open work of a signed version ended, and each file of the zone stays"
        );
        self.owe(id, None);
        Ok(None)
    }

    /// End what each zone owes from an earlier write, before `payload` is recorded. A change of
    /// the files of a zone is made on the row of its version, so that row must be known.
    ///
    /// # Errors
    ///
    /// [`CommandError::Storage`] where a zone that `payload` can change still owes it. Nothing is
    /// recorded for the change then, so the same one goes through later.
    pub(in crate::command) fn settle_before(&self, payload: &Payload) -> Result<(), CommandError> {
        if self.live.is_none() {
            return self.waits_for_a_start(payload);
        }
        for id in self.owing() {
            let Err(End::Waits(why)) = self.settle_open(&id) else {
                continue;
            };
            // A generation reads the journal of each zone, and this one can hold a frame of an update
            // or of a freeze that nobody sees.
            if self.unsettled().is_uncertain(&id) || self.changes_zone(payload, &id) {
                return Err(self.still_owes(&id, &why));
            }
        }
        // The files of such a zone can take its frame out of the journal, and a start then finds no
        // end for the command.
        self.end_again();
        let mut owing = self.owes_ends().into_iter();
        match owing.find(|id| self.changes_zone(payload, id)) {
            Some(id) => Err(self.still_owes(&id, super::write::LATE)),
            None => Ok(()),
        }
    }

    /// The refusal of a change that waits for the end of an earlier one of the zone `id`.
    pub(super) fn still_owes(&self, id: &ZoneId, why: &str) -> CommandError {
        if let Some(command) = self.unsettled().command_of(id) {
            return CommandError::NotSettled { command };
        }
        let is_uncertain = self.unsettled().is_uncertain(id);
        let again = match (is_uncertain, self.zone_book().is_stopped(id)) {
            (true, false) => {
                "the result of its last update or freeze is not known, and the server tries again \
                 each minute: "
            }
            (true, true) => "the result of its last update or freeze is not known: ",
            (false, _) => "",
        };
        CommandError::Storage(StoreError::Failed {
            operation: "ending the last write of a signed zone",
            problem: format!("zone {id}: {again}{why}"),
        })
    }

    /// Whether `payload` gives the zone `id` other files. A rollback names no file, so the records of
    /// the two revisions say it. No file of another zone is read, because damage there can be what the
    /// rollback repairs. A file of this zone that does not read says yes.
    pub(super) fn changes_zone(&self, payload: &Payload, id: &ZoneId) -> bool {
        let directory = std::path::Path::new(crate::ZONES_DIR).join(id.as_str());
        let Payload::Rollback { to } = payload else {
            let mut paths = Vec::new();
            touched_paths_of(payload, &mut paths);
            return paths.iter().any(|path| path.starts_with(&directory));
        };
        let of = |revision| {
            let record = self.recorded_generation(revision).ok()??;
            self.zone_files_in(&record, id).ok()?;
            let own = record.manifest.into_iter();
            let own = own.filter(|file| file.path.starts_with(&directory));
            Some(
                own.map(|file| (file.path, file.digest))
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        let current = self.generations.current().ok().flatten();
        match (of(*to), current.and_then(of)) {
            (Some(after), Some(before)) => after != before,
            _ => true,
        }
    }

    /// Each zone that owes something, and that of a change of keys which a start could not read.
    fn owing(&self) -> Vec<ZoneId> {
        self.adopt_keys();
        self.unsettled().zones()
    }

    /// End what the zone `id` owes from an earlier call.
    pub(super) fn settle_open(&self, id: &ZoneId) -> Result<(), End> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        self.adopt_keys();
        let file = match self.unsettled().of(id) {
            None => return Ok(()),
            Some(Open::Row(work)) => return self.settle_row(live, id, &work),
            Some(Open::Keys(_)) => return self.settle_keys(id),
            Some(Open::Release(work)) => return self.settle_release(live, id, &work),
            Some(Open::Rename(file)) => file,
            Some(Open::Journal(work)) => return self.settle_journal(live, id, &work),
            Some(Open::Freeze(work)) => return self.settle_freeze(id, &work),
        };
        let Some(zone) = self.may_act(&live.snapshot(), id)? else {
            return Ok(());
        };
        // The pointer can be of a later generation than the one that the row was written in.
        self.generations.sync_pointer()?;
        if self.rename_next(&zone, &file)? == Filed::Waits {
            return waits("the file of the version that serves waits for its name");
        }
        self.owe(id, None);
        Ok(())
    }

    /// End the work of a row whose version is not published. The proof of the row says which version
    /// the zone has: the new one is published, and with the one of before the new one goes, because
    /// nothing named it. The next renewal then makes another one.
    fn settle_row(&self, live: &Live, id: &ZoneId, work: &RowWork) -> Result<(), End> {
        let active = self.generations.current()?;
        let row = self.proven_row(work.version.apex(), active)?;
        let published = live.snapshot();
        let Some(now) = self.may_act(&published, id)? else {
            return Ok(());
        };
        let header = &work.file.header;
        if names(row.as_ref(), header) {
            let Some(version) = self.version_on(&now, work)? else {
                self.lose(id, now.apex())?;
                self.owe(id, None);
                return Ok(());
            };
            // Its own room is the one that it takes now.
            self.leave_room_but(Some(id));
            let set = self.set_of(&published, &version);
            self.leave_room_but(None);
            let set = set.map_err(End::Waits)?;
            if self.put_in_force(live, set, (&version, &work.file), None)? == Filed::Lost {
                return Ok(());
            }
            if let Some(octets) = work.before {
                self.retire((now, octets));
            }
            tracing::info!(
                zone = id.as_str(),
                "a signed version whose row was not known serves now"
            );
            return Ok(());
        }
        self.owe(id, None);
        if same_row(row.as_ref(), work.base.as_ref()) {
            self.discard_prepared(id, (header.version(), header.made()));
            return Ok(());
        }
        let reason = other_row(row.as_ref(), work.base.as_ref(), header);
        self.stop_zone(id, &reason);
        refused(NotRenewed::Stopped(Arc::from(reason)))
    }

    /// The version of `work` on `now`, the zone that serves, where one of the two names has its file
    /// whole. `None` where the version is lost: its file is gone, is damaged, or was made from other
    /// records than the zone has now.
    fn version_on(&self, now: &Arc<Zone>, work: &RowWork) -> Result<Option<Arc<Zone>>, End> {
        let mut unread = None;
        for which in [Which::Next, Which::Committed] {
            match read(&self.roots.state.path, now.id(), now.apex(), which) {
                Ok(Some(file)) if *file.header() == work.file.header => {
                    // A generation can have built the zone again since then.
                    return Ok(match Arc::ptr_eq(now, &work.source) {
                        true => Some(Arc::clone(&work.version)),
                        false => file.onto(Zone::clone(now)).ok().map(Arc::new),
                    });
                }
                Err(error) if error.class() == FailureClass::Temporary => unread = Some(error),
                // Damage is no version, and a file of another zone or build is not this one.
                Ok(_) | Err(_) => {}
            }
        }
        match unread {
            Some(error) => Err(error.into()),
            None => Ok(None),
        }
    }
}

/// The zone `id` of an operator in the set of `published`.
pub(super) fn shared<'s>(published: &'s Snapshot, id: &ZoneId) -> Option<&'s Arc<Zone>> {
    let zone = served_zone(published, id)?;
    published.zones.at_apex(zone.apex())
}

pub(super) fn not_made(why: NotMade) -> End {
    End::Refused(NotRenewed::NotMade(why))
}

/// Whether two reads gave the same row, but for its time.
pub(super) fn same_row(one: Option<&WitnessRow>, other: Option<&WitnessRow>) -> bool {
    let value = |row: &WitnessRow| (row.serial, row.digest, row.digest_version);
    one.map(value) == other.map(value)
}

/// Why a zone stops whose row is `row`, and neither the one of the version `header` nor `base`, the
/// one that it was made on.
pub(super) fn other_row(
    row: Option<&WitnessRow>,
    base: Option<&WitnessRow>,
    header: &Header,
) -> String {
    let shown = |row: Option<&WitnessRow>| {
        row.map_or_else(|| String::from("none"), |row| row.serial.to_string())
    };
    format!(
        "{}: its row in the serial witness has the serial {}, and this server wrote {} over {}. \
         Make sure that no other program writes the state root, then restart the server",
        super::start::STOP_FILES,
        shown(row),
        header.version().serial,
        shown(base),
    )
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
