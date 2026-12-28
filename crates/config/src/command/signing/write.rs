//! A write of a zone that this server signs: an update, the record of an ACME challenge, a change of
//! records through the API, and an expiry of records.
//!
//! The source and the signed version move in one turn of the applier: the new version as
//! `signed.next`, then the frame, then the row of the serial witness, then the name of the file, then
//! the publication and the ledger. The frame decides. Before it, a stop leaves a file that the next
//! start deletes. After it, the next start goes on with the same version or signs the source again.
//!
//! A client hears that the write is in the zone only after the ledger has the end of the command,
//! and that it is not only where a restart gives the zone without it. In between the result is not
//! known, and the server tries the end again at each next write of the zone and each minute.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use dns_proto::{Rcode, Serial};
use settings::live::{Live, Snapshot};
use state::{JournalPlace, Recorded, StoreError};
use tadoru_core::{CommandId, CommandState, UnixSeconds};
use zone::journal::JournalId;
use zone::signed_file::Change;
use zone::{MoveStep, SerialScheme, Zone, ZoneId};

use super::guard::{Candidate, StartBars};
use super::renew::{End, NotRenewed, refused, waits};
use super::run::{Outcome, RunInput, SizeKey, SourceKey};
use super::turn::Turn;
use super::unsettled::{CommandEnd, JournalWork, LateEnd, Open, Written};
use super::version::{NewVersion, NotMade, Sources};
use crate::command::journal::record_submit::{Barrier, RecordsEnd, Settled};
use crate::command::journal::updates::{
    Append, Before, Bound, Frame, Held, JournalEnd, Served, UpdateFailed,
};
use crate::command::seams::DoubtShare;
use crate::command::witness::lists::PublishedAs;
use crate::command::witness::system_time;
use crate::command::zone_files::room::Carried;
use crate::command::{CommandError, ConfigManager, Locked, Owed, ZonesHandle};

mod again;

#[cfg(test)]
pub(super) mod hooks;
#[cfg(not(test))]
pub(super) mod hooks {
    pub(in crate::command::signing) enum Step {
        Version,
        Open,
        Begun,
        Append,
        Frame,
        Row,
        Served,
    }

    pub(in crate::command::signing) fn after(_: Step) {}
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
    /// When it stops to wait for an update that did not commit.
    pub deadline: Option<Instant>,
}

impl Client<'_> {
    /// The client of a change that this server makes itself: it always waits. Its write takes the share
    /// in the doubt of the zone.
    pub(in crate::command) const OF_THE_SERVER: Client<'static> = Client {
        wanted: &|| true,
        commits: &|| Some(Box::new(())),
        deadline: None,
    };
}

/// Who hears the end of a write, once its frame decided.
pub(in crate::command) enum Ends {
    /// The row of `commands`: an update, the record of an ACME challenge or an expiry of records.
    Command(CommandId),
    /// The rows of a change of records, whose answer they keep.
    Records(Box<RecordsEnd>),
}

impl Ends {
    pub(super) fn command(&self) -> &CommandId {
        match self {
            Self::Command(command) => command,
            Self::Records(end) => end.command(),
        }
    }
}

/// The version of a write, whose file is on the disk and which nothing names yet.
#[derive(Clone, Copy)]
pub(in crate::command) struct Prepared {
    /// The serial that the clients get.
    pub(in crate::command) serial: Serial,
    /// The journal before the frame.
    pub(in crate::command) before: Before,
}

/// A write of a signed zone, after each check that needs no signature.
pub(in crate::command) struct SignedWrite<'a> {
    pub(in crate::command) command: &'a CommandId,
    /// The digest by which a start finds the command of the frame.
    pub(in crate::command) digest: [u8; 16],
    /// Say who hears the end. `None` where the command can have no row, so nothing is written.
    pub(in crate::command) ends: &'a dyn Fn(Prepared) -> Option<Ends>,
    /// Write the row of the command. `false` where no row stands, so nothing is written. It runs right
    /// before the append, inside the last look at the clock.
    pub(in crate::command) begin: &'a dyn Fn(&Ends) -> bool,
    /// The limit of an expiry of records. The clock has to allow an expiry up to it right before the
    /// frame too.
    pub(in crate::command) through: Option<SystemTime>,
    pub(in crate::command) published: &'a Snapshot,
    pub(in crate::command) before: &'a Zone,
    /// The records after the write, with the serial of the source moved.
    pub(in crate::command) source: Zone,
    pub(in crate::command) change: zone::Change,
    pub(in crate::command) scheme: SerialScheme,
    /// The serial that the SOA of an update asks for ([`Zone::asked_serial`] of `before`). The frame
    /// holds the serial of the source alone. So where a crash loses the version after the frame, the
    /// start takes the next serial of the row, or the one of the source where that is ahead. No
    /// client heard of the one asked for. The time is the one of this turn, under the lock, and not
    /// the moment the update arrived.
    pub(in crate::command) asked: Option<(Serial, SystemTime)>,
    pub(in crate::command) journal: Bound,
    pub(in crate::command) held: Held,
    pub(in crate::command) carried: Carried,
    pub(in crate::command) now: i64,
}

/// A write that serves.
pub(in crate::command) struct Wrote {
    /// The serial that the clients get.
    pub(in crate::command) serial: Serial,
    /// What the rows of a change of records came to.
    pub(in crate::command) records: Option<Settled>,
}

/// Why a write does not serve. In each case but the last, the zone is without it for good.
#[derive(Debug)]
pub(in crate::command) enum NotWritten {
    /// The zone after the write has a record that no signature covers.
    Broken(String),
    /// The zone after the write is too large with its signatures.
    Large(String),
    /// The set of all zones has no room for the version.
    Full(String),
    /// A check across zones or files.
    CrossFile(String),
    /// The SOA of an update asks for a serial that leaves too few for later versions.
    Serial(String),
    /// The zone gets no new version now. A later write can work.
    Later(String),
    /// [`SignedWrite::ends`] or [`SignedWrite::begin`] said no.
    NotBegun,
    /// [`Client::commits`] said no: the client heard already that the change failed.
    Declined,
    /// Whether the zone has the write is not known, and a later turn ends it.
    Unknown(String),
    /// The zone serves the write, and the ledger holds its command as failed: another command has the
    /// place of its frame, which only a change of the files by hand makes. Nothing of it is open.
    Failed(String),
}

impl From<End> for NotWritten {
    fn from(end: End) -> Self {
        Self::Later(end.why())
    }
}

impl From<NotMade> for NotWritten {
    fn from(error: NotMade) -> Self {
        match error {
            NotMade::AboveFile { .. } | NotMade::TooLarge { .. } => Self::Large(error.to_string()),
            error => Self::Later(error.to_string()),
        }
    }
}

impl From<NotWritten> for UpdateFailed {
    fn from(why: NotWritten) -> Self {
        match why {
            NotWritten::Broken(reason)
            | NotWritten::Full(reason)
            | NotWritten::Serial(reason)
            | NotWritten::CrossFile(reason) => Self::refused(Rcode::REFUSED, reason),
            NotWritten::Large(why) | NotWritten::Later(why) => Self::failed(no_version(&why)),
            NotWritten::NotBegun => Self::failed("the ledger took no row of it"),
            NotWritten::Declined => Self::Abandoned,
            NotWritten::Unknown(reason) | NotWritten::Failed(reason) => Self::NotKnown { reason },
        }
    }
}

/// What an update hears where its zone gets no new version for `why`. Nothing of it is written.
pub(in crate::command) fn no_version(why: &str) -> String {
    format!("the zone has no new signed version, so the update is not in the zone: {why}")
}

/// The words of a zone that owes the ledger the end of its last write.
pub(super) const LATE: &str = "the ledger did not take the end of the last write of the zone. The \
                               server tries again each minute";

impl ZonesHandle<'_> {
    /// Whether an update of the zone `id` waits for signatures, which can take long.
    pub fn signs_updates(self, id: &ZoneId) -> bool {
        let Some(published) = self.manager.live.as_ref().map(|live| live.snapshot()) else {
            return false;
        };
        let mut zones = published.zones.iter();
        zones.any(|zone| zone.id() == id && Candidate::Zone(zone).is_signed())
    }
}

impl Locked<'_> {
    /// Whether a write of `zone` goes the way of a signed zone.
    pub(in crate::command) fn is_signed(&self, zone: &Zone) -> bool {
        Candidate::Zone(zone).is_signed()
    }

    /// The barrier of an update, the record of an ACME challenge, a change of records and an expiry
    /// of records of the zone `id`, which can be signed, before any read or row of it. What an
    /// earlier write owes ends first, with `clock` for a settlement, and the facts of the zone allow
    /// a new version. A zone that is turned off passes, because each of the four says so itself. Each
    /// other writer of a journal keeps the bar of a signed zone.
    pub(in crate::command) fn write_barrier(
        &self,
        id: &ZoneId,
        clock: &dyn Fn() -> i64,
    ) -> Barrier {
        let Some(bar) = self.signing_bar(id) else {
            return self.tried_barrier(id, clock);
        };
        let tried = Barrier::from(self.try_owed(id, clock));
        if !matches!(tried, Barrier::Open) {
            return tried;
        }
        let Some(live) = &self.live else {
            return Barrier::Stopped { reason: bar };
        };
        let published = live.snapshot();
        let mut zones = published.zones.iter();
        if zones.any(|zone| zone.id() == id && !zone.enabled()) {
            return Barrier::Open;
        }
        self.end_again();
        let settled = self.settle_open(id);
        // The end of the open work is a second thing that the ledger can refuse, whoever wrote it.
        if let Some(command) = self.unsettled().late_of(id) {
            return Barrier::Owed {
                command: Some(command),
                reason: String::from(LATE),
            };
        }
        if let Some((command, reason)) = self.owed_barrier(id) {
            return Barrier::Owed { command, reason };
        }
        if let Err(end) = settled {
            return match self.unsettled().write_of(id) {
                Some(command) => Barrier::Owed {
                    command: Some(command),
                    reason: end.why(),
                },
                None => Barrier::Waits { reason: end.why() },
            };
        }
        if let Err(open) = self.nothing_open() {
            let reason = CommandError::from(open).to_string();
            return Barrier::Waits { reason };
        }
        match self.read_signed(live, id) {
            Ok(_) => Barrier::Open,
            Err(End::Refused(NotRenewed::NotSigned)) => Barrier::Stopped { reason: bar },
            Err(End::Refused(NotRenewed::Stopped(reason))) => Barrier::Stopped {
                reason: String::from(&*reason),
            },
            Err(end) => Barrier::Waits { reason: end.why() },
        }
    }

    /// Write `write` and give the clients its zone. Where `turn` asks for work with no lock, what this
    /// gives goes nowhere and nothing is written, but for the first journal of the zone. That one is
    /// empty, and the next write of the zone takes it. A journal made anew in each turn would have
    /// another name each time, and no run would fit.
    pub(in crate::command) fn write_signed(
        &self,
        live: &Live,
        turn: &Turn<'_>,
        write: SignedWrite<'_>,
        client: Client<'_>,
    ) -> Result<Wrote, NotWritten> {
        let id = write.before.id();
        let read = self.read_signed(live, id)?;
        self.keeps_room(&read, &write)?;
        let is_filed = self.settle_next(&read)?;
        let keys = self.keys_of(&read)?;
        let Some(clock) = self.signing_clock.get() else {
            return Err(End::Refused(NotRenewed::ClockStopped).into());
        };
        let journal = match write.journal {
            Bound::Journal(journal) => journal,
            Bound::None => self
                .made_journal(id, write.published.revision.value())
                .map_err(|error| NotWritten::Later(error.to_string()))?,
        };
        let source = Arc::new(write.source);
        let digest = source.source_digest();
        let step = MoveStep {
            before: write.before.soa().serial,
            after: source.soa().serial,
            change: write.change,
        };
        let command = write.digest;
        let (transactions, encoded) = journal
            .encode_steps(command, std::slice::from_ref(&step), write.now)
            .map_err(|(Append::Refused(reason) | Append::Io { reason, .. })| {
                NotWritten::Later(reason)
            })?;
        let Some((sequence, checksum)) = encoded.last() else {
            let why = "the write has no transaction";
            return Err(NotWritten::Later(String::from(why)));
        };
        let frame = Frame {
            sequence,
            checksum,
            command,
        };

        // Each refusal that needs no signature comes before the first one.
        let key = SourceKey::Content(digest.octets());
        let size = SizeKey {
            source: key.clone(),
            shape: keys.shape(),
            denial: read.policy.denial(),
        };
        // A freeze that comes between this turn and the next one sees the zone in the list.
        let asks = || {
            if let Some(runs) = turn.runs {
                runs.enters(|| self.unsettled().lists(id));
            }
            End::Waits(String::from("its signatures are made with no lock"))
        };
        let sizes = turn.sizes(size, &source).ok_or_else(asks)?;
        let served = read.zone.served_count();
        Sources::takes(&keys, &read.policy, &sizes.size, served)?;
        (sizes.takes).map_err(|error| NotWritten::Broken(error.to_string()))?;
        let room = (read.published.zones).room_for_version(id, sizes.size.records);
        room.map_err(|error| NotWritten::Full(error.to_string()))?;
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
            // A change of notes alone keeps the serial of the source. Its frame needs a version too,
            // so the file does not count as one that has it. An SOA that asks for a serial can change
            // nothing else that is served.
            is_filed: is_filed && step.before != step.after && write.asked.is_none(),
            asked: write.asked.map(|(asked, _)| asked),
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
        let (outcome, signed_at, room) = run.ok_or_else(asks)?.into_parts();
        debug_assert!(!matches!(outcome, Outcome::Same), "each write is a version");
        let mut version = NewVersion::of(outcome, signed_at, header, room)?;

        // The set with the version is judged before anything of the update is written.
        let zones = self
            .set_with_held(write.published, write.held, Arc::clone(&version.zone))
            .map_err(|refused| NotWritten::CrossFile(refused.to_string()))?;
        let compared = version.compared.take();
        let compared: Vec<_> = (compared.into_iter())
            .map(|compared| (id.clone(), compared))
            .collect();
        let (zones, emptied) = self.listed(zones, PublishedAs::Versions(&compared, &[]));
        let serve = version.serve(read.row.as_ref(), read.active.map(|active| active.value()));
        let now = UnixSeconds::new(self.wall_now());
        let refusal = self.refusal_of(std::slice::from_ref(&serve), read.active, now);
        if let Some(error) = refusal.map_err(End::from)? {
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
        let prepared = Prepared {
            serial: version.id.serial,
            before: journal.before(write.published.revision.value()),
        };
        let begun = (write.ends)(prepared).ok_or(NotWritten::NotBegun);
        let begun = begun.and_then(|ends| match (client.commits)() {
            Some(doubt) => Ok((ends, doubt)),
            None => Err(NotWritten::Declined),
        });
        let (ends, doubt) =
            begun.inspect_err(|_| self.discard_prepared(id, (version.id, &version.made)))?;
        let work = Arc::new(JournalWork {
            version: Arc::clone(&version.zone),
            source: Arc::clone(&read.zone),
            ends,
            file,
            base: read.row,
            serve,
            place,
            frame,
            carried: write.carried,
            revision: write.published.revision.value(),
            now: write.now,
            journal: Mutex::new(Written::of(journal)),
            has_row: AtomicBool::new(false),
            _room: version.room.take(),
        });
        self.unsettled()
            .doubt(write.command, self.doubt_with(id, doubt));
        // It stands before the row and the frame, so no way out of either loses it, a panic neither.
        self.owe(id, Some(Open::Journal(Arc::clone(&work))));
        hooks::after(hooks::Step::Open);
        let mut is_begun = true;
        let mut wrote = false;
        let appended = self.signing_moment(clock, newest_inception, &[version.at], |last, now| {
            if !version.times.hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(super::version::NotMade::Times));
            }
            let expires = |through| now.expiry.is_ok_and(|limit| limit.through >= through);
            if !write.through.is_none_or(expires) {
                return waits("the zone clock allows no expiry of these records now");
            }
            // No refusal of the clock comes after this, so none leaves a row.
            work.has_row.store(true, Ordering::Relaxed);
            is_begun = (write.begin)(&work.ends);
            if !is_begun {
                return waits("the change has no row");
            }
            hooks::after(hooks::Step::Begun);
            match work.append(&transactions, encoded) {
                Ok(()) => Ok(()),
                Err(Append::Refused(reason)) => waits(reason),
                Err(Append::Io { reason, .. }) => {
                    wrote = true;
                    waits(reason)
                }
            }
        });
        if let Err(end) = appended {
            if !wrote {
                self.owe(id, None);
                self.unsettled().end_doubt(write.command);
                self.discard_prepared(id, (version.id, &version.made));
                return Err(match is_begun {
                    true => end.into(),
                    false => NotWritten::NotBegun,
                });
            }
            let why = end.why();
            return Err(match self.take_back(id, &work) {
                Ok(()) => End::Waits(why).into(),
                Err(later) => self.not_known(id, &format!("{why}. {}", later.why())),
            });
        }
        hooks::after(hooks::Step::Frame);
        let served = self
            .serve_work(live, id, &work, Some((zones, emptied)))
            .map_err(|end| self.not_known(id, &end.why()))?;
        let ended = self.end_work(id, &work, served, write.now);
        let records = ended?;
        let serial = prepared.serial;
        tracing::debug!(
            zone = id.as_str(),
            serial = serial.value(),
            "a write of a signed zone serves"
        );
        Ok(Wrote { serial, records })
    }

    /// Give the ledger the end of `work`, which serves as `served`. The rows of a change of records
    /// give what they came to: a result that the ledger did not take is then what the zone owes.
    fn end_work(
        &self,
        id: &ZoneId,
        work: &JournalWork,
        served: Served,
        now: i64,
    ) -> Result<Option<Settled>, NotWritten> {
        match &work.ends {
            Ends::Command(command) => {
                (self.end_served(id, command, work.place, work.now)).map(|()| None)
            }
            Ends::Records(end) => {
                self.unsettled().end_doubt(end.command());
                Ok(Some(self.settle_records(id, end, served, now)))
            }
        }
    }

    /// Give the ledger the end of the command `id`, whose frame the zone `zone` serves at `place`.
    fn end_served(
        &self,
        zone: &ZoneId,
        id: &CommandId,
        place: JournalPlace,
        now: i64,
    ) -> Result<(), NotWritten> {
        let error = match self.give_end(zone, id, CommandEnd::Served(place), now) {
            Ok(None) => return Ok(()),
            Ok(Some(reason)) => return Err(NotWritten::Failed(reason)),
            Err(error) => error,
        };
        // The next start then reads a journal that lost its end as lost.
        let highest = self.control.record_highest(place);
        let highest = highest.map_or_else(|error| error.to_string(), |()| String::from("written"));
        Err(NotWritten::Unknown(format!(
            "the update is served, and the ledger did not take its end: {error}. The place of its \
             frame: {highest}"
        )))
    }

    /// Give the ledger `end`, the end of `command` in the zone `id`. Each end of a command of a signed
    /// zone goes this way, and the zone owes the one that the ledger does not take: the next write of
    /// the zone and the timer give it again. `Some` is the reason where the ledger holds a served
    /// command as failed.
    ///
    /// # Errors
    ///
    /// The ledger did not take it.
    pub(in crate::command) fn give_end(
        &self,
        id: &ZoneId,
        command: &CommandId,
        end: CommandEnd,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let (control, now) = (&self.control, UnixSeconds::new(now));
        let activated = CommandState::Activated;
        let ended = match &end {
            CommandEnd::Served(place) => control
                .finish_in_journals(command, activated, None, now, &[*place])
                .map(|()| None)
                .or_else(|_| self.finish_placed(command, &[*place], now)),
            CommandEnd::Unchanged => {
                (control.set_state(command, activated, None, now)).map(|()| None)
            }
            CommandEnd::Failed(problem) => {
                (control.fail_unwritten(command, problem, now)).map(|()| None)
            }
            CommandEnd::Releases(problem) => {
                (control.fail_releasing(command, problem, now)).map(|()| None)
            }
        };
        let failed = ended.or_else(|error| {
            // A zone that is not signed owes only what it owed before.
            if self.signing_bar(id).is_none() && self.unsettled().late_of(id).is_none() {
                return Err(error);
            }
            // A commit can answer with an error, and a renewal can end the command by its frame.
            let row = control.get(command);
            let has_end = |row: &Option<Recorded>| {
                (row.as_ref()).is_none_or(|row| !row.state.needs_recovery())
            };
            let Some(row) = row.ok().filter(has_end) else {
                tracing::warn!(
                    zone = id.as_str(),
                    command = command.as_str(),
                    error = error.to_string(),
                    "the ledger did not take the end of a write of a signed zone"
                );
                let command = command.clone();
                self.unsettled().late(id, Some(LateEnd { command, end }));
                return Err(error);
            };
            let is_served = matches!(end, CommandEnd::Served(_));
            let row = row.filter(|row| is_served && row.state == CommandState::Failed);
            Ok(row.map(|row| row.problem.unwrap_or_default()))
        })?;
        self.unsettled().end_doubt(command);
        self.unsettled().late(id, None);
        Ok(failed)
    }

    /// Each signed zone that serves, with a result of a change of records that the ledger did not take.
    pub(super) fn owed_results(&self) -> Vec<ZoneId> {
        let owed = self.owed.lock().unwrap_or_else(PoisonError::into_inner);
        let results = owed.iter().filter_map(|(id, owed)| match owed {
            Owed::Result(_) => id.clone(),
            _ => None,
        });
        let mut zones: Vec<ZoneId> = results.collect();
        drop(owed);
        zones.retain(|id| self.serves_signed(id));
        zones
    }

    /// Each signed zone whose last write has an end that the ledger did not take.
    pub(in crate::command) fn owes_ends(&self) -> Vec<ZoneId> {
        let late = self.unsettled().lates().into_keys();
        late.chain(self.owed_results()).collect()
    }
}

impl ConfigManager {
    /// `doubt` with a share for the server itself, so a write that has no client puts the zone `id` in
    /// doubt too.
    fn doubt_with(&self, id: &ZoneId, doubt: DoubtShare) -> DoubtShare {
        match &self.updates_waiting {
            Some(queue) => Box::new((doubt, queue.doubt(id))),
            None => doubt,
        }
    }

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
