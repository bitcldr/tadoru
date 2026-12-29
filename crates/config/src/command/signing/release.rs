//! The end of the hold of a signed zone, by a person who saw what stands and what the risk is.
//!
//! The zone then serves the version that its row names, where that one is whole and in its time, or a
//! new one of the key file in place. Each turn judges all from its start and compares it with what the
//! person saw. The turn that has the version writes the audit row first. Then one write of the serial
//! witness ends the hold and moves the row, and it leaves a receipt. After that the clients get the
//! version, and the audit row gets its end by the receipt.
//!
//! So a cut or an error can only fall between two of these steps, and the receipt says which. While a
//! step has no known end, the zone waits with [`Open::Release`], and no other change of it starts.
//!
//! With the server stopped, the same steps run without a publication. That way takes the version of the
//! row alone, because it makes no signature, and the next start serves it.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use dns_proto::Name;
use settings::live::{Live, Snapshot};
use signer::{KeyFile, KeyFileId};
use state::{
    AuditState, MAX_TEXT, NewOverride, OverrideEnd, OverrideWay, ServedKey, SigningRelease,
    StoreError,
};
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, Clock, CommandId, Revision, UnixSeconds};
use zone::sign::SignatureTimes;
use zone::signed_file::Change;
use zone::{Compared, SigningPolicy, Zone, ZoneId};
use zone_store::zone_clock::{NoSigning, SharedClock, SigningTime, stopped_moment};

use super::admission::Room;
use super::ask::{Ask, AskId, Runs};
use super::hold_evidence::{Rests, served_key};
use super::preview::{OverrideError, Stands, other_stop};
use super::renew::{
    End, Filed, NotRenewed, Read, not_made, refused, same_row, shared, waits, wrote_nothing,
};
use super::run::{RunInput, SizeKey, Sizes, SourceKey};
use super::source::Again;
use super::source_at::{Found, Records};
use super::start::{names, serve_of};
use super::turn::{Turn, hooks};
use super::unsettled::Open;
use super::version::{NamedFile, NewVersion, NotMade, Reusable, Sources, reusable};
use crate::command::applying::Purpose;
use crate::command::handles::{SigningHandle, StoppedHandle};
use crate::command::journal::updates::Head;
use crate::command::witness::apex_key;
use crate::command::witness::lists::PublishedAs;
use crate::command::{By, CommandError, ConfigManager, HostClock, Locked};

/// Who says the time.
#[derive(Clone, Copy)]
pub(in crate::command) enum Teller<'a> {
    /// The zone clock of the running server.
    Server,
    Stopped(HostClock<'a>),
}

/// What a person asks for, with the answer to the preview that they saw.
#[derive(Clone, Copy)]
pub(in crate::command) struct NewRelease<'a> {
    pub(in crate::command) command: &'a CommandId,
    pub(in crate::command) actor: &'a str,
    /// Who the same person is, for the audit alone.
    pub(in crate::command) by: &'a Acting,
    pub(in crate::command) authority: &'a Authority,
    pub(in crate::command) apex: &'a Name<'a>,
    pub(in crate::command) ask: &'a AskId,
    pub(in crate::command) teller: Teller<'a>,
    /// The look at the parent on which the end rests, where no person asked for it.
    pub(super) rests: Option<Rests<'a>>,
}

/// Why the clock refuses an end of a hold that rests on a look.
const NO_END: &str = "the clock of this server lets no wait end now, so the hold stands";

/// The command, the actor, the apex and the way of an override.
pub(super) type Asked<'a> = (&'a CommandId, &'a str, &'a Name<'a>, OverrideWay);

impl<'a> NewRelease<'a> {
    fn asked(&self) -> Asked<'a> {
        (self.command, self.actor, self.apex, OverrideWay::Serve)
    }
}

/// The clock that a turn asks.
#[derive(Clone, Copy)]
enum Told<'a> {
    By(&'a SharedClock),
    Stopped(HostClock<'a>),
}

/// The end of a hold whose version the clients do not have yet.
#[derive(Debug)]
pub(super) struct ReleaseWork {
    pub(super) command: CommandId,
    /// Whether the write of the witness is proven. Without it the hold can stand.
    has_ended: bool,
    version: Arc<Zone>,
    file: Arc<NamedFile>,
    /// Whether this change made the file, so that it goes where the hold stands.
    is_new: bool,
    /// The zone in the set of the clients.
    source: Arc<Zone>,
    /// The share of the version in the memory, which goes back with this work.
    room: Option<Arc<Room>>,
}

impl ReleaseWork {
    /// How many records more than the zone that serves the version has.
    pub(super) fn adds(&self) -> usize {
        let served = self.source.served_count();
        self.version.served_count().saturating_sub(served)
    }

    /// The same work after the proof that the hold ended.
    fn ended(&self) -> Arc<Self> {
        Arc::new(Self {
            command: self.command.clone(),
            has_ended: true,
            version: Arc::clone(&self.version),
            file: Arc::clone(&self.file),
            is_new: self.is_new,
            source: Arc::clone(&self.source),
            room: self.room.clone(),
        })
    }
}

/// What one release keeps from its first turn to its last.
struct Kept {
    _runs: Runs,
    taken: Ask,
    /// Whether an earlier turn found that no version of the row can serve. The time only goes on, so
    /// no later turn asks again.
    needs_new: bool,
    /// The id of the audit row, which the header of a new version names too.
    audit: [u8; 16],
}

/// What a turn found, where all that the person saw stands.
struct Judged {
    id: ZoneId,
    /// What the clients get now, or `None` with the server stopped.
    published: Option<Arc<Snapshot>>,
    source: Arc<Zone>,
    key: SourceKey,
    head: Option<Head>,
    sizes: Sizes,
    keys: Arc<KeyFile>,
    policy: SigningPolicy,
    stands: Stands,
}

/// The set that the clients have, and each name that a set withholds.
pub(super) type Seen<'a> = (&'a Snapshot, &'a [(Name<'static>, Arc<str>)]);

/// What the turn that ends a hold has for its publication, so that it reads nothing again.
struct Fresh {
    again: Again,
    /// The difference that the run made.
    compared: Option<Compared>,
}

/// The version that the zone serves after its hold.
enum Version {
    /// The one that the row names, with the time at which it was judged.
    Row(Box<Reusable>, SigningTime),
    New(Box<NewVersion>),
}

impl Version {
    fn zone(&self) -> &Arc<Zone> {
        match self {
            Self::Row(row, _) => &row.zone,
            Self::New(new) => &new.zone,
        }
    }

    fn times(&self) -> &SignatureTimes {
        match self {
            Self::Row(row, _) => &row.times,
            Self::New(new) => &new.times,
        }
    }

    /// The time at which the version was judged or made. A step of the wall clock after it refuses the
    /// end of the hold.
    fn since(&self) -> SigningTime {
        match self {
            Self::Row(_, at) => *at,
            Self::New(new) => new.at,
        }
    }
}

/// `text` as the ledger takes it.
pub(super) fn bounded(text: &str) -> String {
    const MORE: &str = " [cut]";
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(MAX_TEXT - MORE.len());
    format!("{}{MORE}", &text[..end])
}

/// What a person does about a clock in doubt with the server stopped.
const RESUME: &str = "then run `tadoru zone clock resume`, and ask again";

fn not_done(end: End) -> OverrideError {
    OverrideError::Refused(words(end))
}

fn words(end: End) -> String {
    match end {
        End::Refused(why) => why.to_string(),
        End::Waits(why) => why,
    }
}

impl SigningHandle<'_> {
    /// End the hold of the zone at `apex` and serve it signed, as command `command` of `actor`, who saw
    /// the way `ask` of a preview. It gives the answer that the audit keeps, and a repeat of the
    /// command gets the same one.
    ///
    /// # Errors
    ///
    /// [`OverrideError`]. A failure before the first write leaves no row in the audit, and the log
    /// says it.
    pub fn release_hold(
        &self,
        command: &CommandId,
        (actor, by): (&str, &By),
        apex: &Name<'_>,
        ask: &AskId,
    ) -> Result<String, OverrideError> {
        self.manager.release_hold(&NewRelease {
            command,
            actor,
            by: &by.2,
            authority: &by.1,
            apex,
            ask,
            teller: Teller::Server,
            rests: None,
        })
    }
}

impl StoppedHandle<'_> {
    /// [`SigningHandle::release_hold`] with the server stopped, where `clock` reads the clocks of the
    /// host. It makes no signature, so it takes the version that the row names and no other. The next
    /// start serves it.
    ///
    /// # Errors
    ///
    /// [`OverrideError`]. A clock that is in doubt refuses, and the words say how to end that.
    pub fn release_hold(
        &self,
        command: &CommandId,
        (actor, by): (&str, &Acting),
        apex: &Name<'_>,
        ask: &AskId,
        clock: HostClock<'_>,
    ) -> Result<String, OverrideError> {
        self.manager.release_hold(&NewRelease {
            command,
            actor,
            by,
            authority: &Authority::Socket,
            apex,
            ask,
            teller: Teller::Stopped(clock),
            rests: None,
        })
    }
}

impl ConfigManager {
    /// End the hold of the zone of `ask` and serve it signed, or go on with its key file where it
    /// waits for another one. It gives the answer that the audit row keeps, and a repeat of the
    /// command gets the same one. A zone that is too large for one turn is signed with no lock.
    ///
    /// # Errors
    ///
    /// [`OverrideError`]. One before the first write leaves no row, and the log says it.
    pub(in crate::command) fn release_hold(
        &self,
        ask: &NewRelease<'_>,
    ) -> Result<String, OverrideError> {
        let mut kept = None;
        let done = self.in_turns(|guard, turn| {
            let applying = self.hold_by(guard, Purpose::Command)?;
            match applying.locked().release(ask, &mut kept, turn) {
                Ok(None) => Err(CommandError::Busy),
                Ok(Some(answer)) => Ok(Ok(answer)),
                Err(error) => Ok(Err(error)),
            }
        });
        let done = done.unwrap_or_else(|error| match error {
            CommandError::Stopping => Err(OverrideError::Stopping),
            error => Err(OverrideError::Refused(error.logged().to_string())),
        });
        if let Err(error) = &done {
            tracing::warn!(
                command = %ask.command,
                zone = %ask.apex,
                reason = %error,
                "the hold of a signed zone was not ended"
            );
        }
        done
    }
}

impl Locked<'_> {
    /// One turn of [`ConfigManager::release_hold`]. `None` where it asks for work with no lock.
    fn release(
        &self,
        ask: &NewRelease<'_>,
        kept: &mut Option<Kept>,
        turn: &Turn<'_>,
    ) -> Result<Option<String>, OverrideError> {
        let kept = match kept {
            Some(kept) => kept,
            None => {
                if let Some(answer) = self.answer_to(ask.asked())? {
                    return Ok(Some(answer));
                }
                // A request sent again while this one signs with no lock finds no row yet.
                let who = (ask.command, ask.actor, &*apex_key(ask.apex));
                let runs = self.override_asks().begins(who)?;
                kept.insert(Kept {
                    _runs: runs,
                    taken: self.take_kept(ask.actor, ask.apex, OverrideWay::Serve, ask.ask)?,
                    needs_new: false,
                    audit: rand::random(),
                })
            }
        };
        let Some(judged) = self.judge_release(ask.apex, &kept.taken, turn)? else {
            return Ok(None);
        };
        if let Some(rests) = ask.rests
            && !self.still_admits(rests, &judged)
        {
            return Err(OverrideError::Changed);
        }
        let clock = match (ask.teller, self.signing_clock.get()) {
            (Teller::Stopped(host), _) => Told::Stopped(host),
            (Teller::Server, Some(clock)) => Told::By(clock),
            (Teller::Server, None) => {
                return Err(not_done(End::Refused(NotRenewed::ClockStopped)));
            }
        };
        let Some(version) = self.version_to_serve(&judged, kept, clock, turn)? else {
            return Ok(None);
        };
        // Judged before the first write, so no hold ends for a version that cannot serve. With no
        // server, the next start judges the zone against the others.
        if let Some(published) = &judged.published {
            let set = self.set_of(published, version.zone());
            set.map_err(|error| not_done(End::Refused(NotRenewed::NotTaken(error))))?;
        }
        self.carry_out(ask, kept, judged, version, clock).map(Some)
    }
}

impl ConfigManager {
    /// The answer to the override `asked` where the ledger knows its command, or `None` for a new one.
    pub(super) fn answer_to(
        &self,
        (command, actor, apex, way): Asked<'_>,
    ) -> Result<Option<String>, OverrideError> {
        let unknown = |error: StoreError| OverrideError::OutcomeUnread(error.to_string());
        let Some(row) = self.control.signing_override(command).map_err(unknown)? else {
            return match self.control.get(command).map_err(unknown)? {
                Some(_) => Err(OverrideError::OtherCommand(command.clone())),
                None => Ok(None),
            };
        };
        if (row.asked, &row.apex, &*row.actor) != (way, &apex_key(apex), actor) {
            return Err(OverrideError::OtherCommand(command.clone()));
        }
        let result = row.result.unwrap_or_default();
        match row.state {
            AuditState::Applied => Ok(Some(result)),
            AuditState::Failed => Err(OverrideError::Failed {
                command: command.clone(),
                problem: result,
            }),
            AuditState::Received => {
                Err(OverrideError::NotSettled(format!("the override {command}")))
            }
            AuditState::Unknown => Err(OverrideError::NotKnown(command.clone())),
        }
    }
}

impl Locked<'_> {
    /// Whether the look of `rests` still admits the end of the hold that `judged` found.
    fn still_admits(&self, rests: Rests<'_>, judged: &Judged) -> bool {
        let (stands, keys) = (&judged.stands, &*judged.keys);
        let served = served_key(stands.noted.served);
        match (&stands.noted.hold, &stands.named) {
            (Some(hold), Some((_, named))) => {
                self.rests_admit(rests, &stands.apex, hold.word, (keys, served), named)
            }
            _ => false,
        }
    }

    /// Judge all that the person of `taken` saw again, with the records. The records are read here
    /// and not taken from the preview, and what names their files is compared after that read too.
    ///
    /// Each turn reads the files and the journal under the lock, because only that proves what stands.
    /// That takes about 0.3 seconds for the 100,000 records that the files of a zone hold at most, and
    /// 0.4 to 0.6 seconds for as many in a journal.
    /// The digest of the records costs more for a large zone, so the turn asks for it, and `None` says
    /// that. The answer holds for a later turn that reads the same octets.
    fn judge_release(
        &self,
        apex: &Name<'_>,
        taken: &Ask,
        turn: &Turn<'_>,
    ) -> Result<Option<Judged>, OverrideError> {
        let mut stands = self.judged_again(apex, taken)?;
        let Some((id, _)) = stands.named.clone() else {
            return Err(OverrideError::Changed);
        };
        let Records::Read {
            zone: source,
            key,
            head,
            ..
        } = &stands.records
        else {
            return Err(OverrideError::Changed);
        };
        let (source, key, head) = (Arc::clone(source), key.clone(), *head);
        let (Some(keys), Some(policy)) = (stands.key.take(), source.overrides().signing()) else {
            return Err(OverrideError::Changed);
        };
        let policy = policy.clone();
        let size = SizeKey {
            source: key.clone(),
            shape: keys.shape(),
            denial: policy.denial(),
        };
        let Some(sizes) = turn.sizes(size, &source) else {
            return Ok(None);
        };
        if taken.found != Found::Read(sizes.digest.octets()) {
            return Err(OverrideError::Changed);
        }
        Ok(Some(Judged {
            id,
            published: self.live.as_ref().map(|live| live.snapshot()),
            source,
            key,
            head,
            sizes,
            keys: Arc::new(keys),
            policy,
            stands,
        }))
    }

    /// What stands at `apex` now with the records read again, where the person of `taken` saw the same
    /// zone there, or none, and their way is still open. The digest of the records is not compared.
    pub(super) fn judged_again(
        &self,
        apex: &Name<'_>,
        taken: &Ask,
    ) -> Result<Stands, OverrideError> {
        let mut stands = self.stands_again(&apex.clone().into_owned(), taken)?;
        let revision = stands.noted.revision;
        let named = self.named_at(apex, revision);
        stands.named = named.map_err(OverrideError::Unknown)?;
        if !stands.names_the_noted_zone() {
            return Err(OverrideError::Changed);
        }
        if let Some(named) = &stands.named {
            let records = self.records_of(named, revision);
            super::preview::hooks::records_read();
            if let Records::NotRead(reason) = records {
                return Err(OverrideError::Unknown(reason));
            }
            if stands.noted.files != Some(self.marks_of(&named.0)) {
                return Err(OverrideError::Changed);
            }
            stands.records = records;
        }
        let is_read = matches!(stands.records, Records::Read { .. });
        if is_read != matches!(taken.found, Found::Read(_)) {
            return Err(OverrideError::Changed);
        }
        if self.live.is_none() {
            stands.times = self.served_times(&stands).map_err(OverrideError::Unknown)?;
        }
        stands.judge(taken.way).map_err(OverrideError::Refused)?;
        Ok(stands)
    }

    /// The version that the zone of `judged` serves after its hold: the one of its row, where it is
    /// whole and in its time, or a new one. Each refusal that costs no signature comes first. `None`
    /// where the turn asks for work with no lock.
    fn version_to_serve(
        &self,
        judged: &Judged,
        kept: &mut Kept,
        clock: Told<'_>,
        turn: &Turn<'_>,
    ) -> Result<Option<Version>, OverrideError> {
        let Judged {
            id,
            source,
            sizes,
            keys,
            policy,
            ..
        } = judged;
        let row = judged.stands.noted.row.as_ref();
        if !self.unsettled().takes_a_row() {
            return Err(OverrideError::NotSettled(String::from(
                "too many signed zones wait for the write of their row",
            )));
        }
        let at = self.told(clock, &[], Ok).map_err(not_done)?;
        let root = &self.roots.state.path;
        if !kept.needs_new {
            // The proof of a file against its records reads both whole. Only the file that the row, the
            // keys and the policy name gets one, and only in one turn.
            let found = reusable(root, source, row, (keys, policy), at.wall());
            match found.map_err(|error| OverrideError::Unknown(error.to_string()))? {
                Some(found) => return Ok(Some(Version::Row(Box::new(found), at))),
                None => kept.needs_new = true,
            }
        }
        let Some(published) = &judged.published else {
            // It can end between the look of this turn and the look at the file.
            return Err(OverrideError::Changed);
        };

        let read = Read {
            published: Arc::clone(published),
            zone: Arc::clone(source),
            policy: policy.clone(),
            row: row.cloned(),
            active: Some(judged.stands.noted.revision),
        };
        // The proof of the row reads the facts of the signing again.
        let hold = &judged.stands.noted.hold;
        let may = |_: &ZoneId| Ok(self.protected().hold(source.apex()) == *hold);
        self.settle_next_where(&read, may).map_err(not_done)?;
        self.adopt_settled(id, source.apex(), &mut kept.taken)?;
        // The run is made on the row as the next turn reads it, so that turn finds the run.
        let row = kept.taken.noted.row.as_ref();

        let size = sizes.size;
        // The zone served before its hold, so no count of records refuses its signatures.
        let takes = Sources::takes(keys, policy, &size, usize::MAX);
        takes.map_err(|error| not_done(not_made(error)))?;
        let takes = sizes.takes.clone().map_err(|error| not_made(error.into()));
        takes.map_err(not_done)?;
        let room = published.zones.room_for_version(id, size.records);
        room.map_err(|error| not_done(End::Refused(NotRenewed::NoRoom(error.to_string()))))?;

        let input = RunInput {
            key: judged.key.clone(),
            source: Arc::clone(source),
            served: None,
            before: shared(published, id).cloned(),
            old: None,
            row: row.cloned(),
            keys: Arc::clone(keys),
            policy: policy.clone(),
            scheme: source
                .overrides()
                .serial()
                .unwrap_or_else(|| published.server.zone_defaults().serial()),
            is_filed: false,
            asked: None,
            change: Change::Release { audit: kept.audit },
            size,
        };
        let header = input.header();
        let stops = || self.closing.load(Ordering::SeqCst) || self.admission.is_stopping();
        let run = match turn.version(input, &at, &stops) {
            Ok(Some(run)) => run,
            Ok(None) => return Ok(None),
            Err(_) => return Err(OverrideError::Stopping),
        };
        let (outcome, signed_at, room) = run.into_parts();
        let new = NewVersion::of(outcome, signed_at, header, room);
        Ok(Some(Version::New(new.map_err(not_done)?)))
    }

    /// Take what the end of a prepared file of the zone `id` changed into `taken`, so that the next turn
    /// does not see it as a change of another one: the two files of its versions, and the time of the
    /// last write of its row. This turn compared all of them before.
    fn adopt_settled(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        taken: &mut Ask,
    ) -> Result<(), OverrideError> {
        let [.., committed, next] = self.marks_of(id);
        if let Some([.., own_committed, own_next]) = &mut taken.noted.files {
            (*own_committed, *own_next) = (committed, next);
        }
        let row = self
            .witness_at(&apex.clone().into_owned(), None)
            .map_err(OverrideError::Unknown)?
            .row;
        if !same_row(row.as_ref(), taken.noted.row.as_ref()) {
            return Err(OverrideError::Changed);
        }
        taken.noted.row = row;
        Ok(())
    }

    /// Write the override: its row, the file of a new version, and the end of the hold. Then give the
    /// clients the version, and the row its end.
    fn carry_out(
        &self,
        ask: &NewRelease<'_>,
        kept: &Kept,
        judged: Judged,
        mut version: Version,
        clock: Told<'_>,
    ) -> Result<String, OverrideError> {
        let Judged {
            id,
            published,
            source,
            head,
            sizes,
            keys,
            stands,
            ..
        } = judged;
        let judged_file = keys.identity();
        let noted = stands.noted;
        let now = UnixSeconds::new(self.wall_now());
        let key = apex_key(source.apex());
        let (shown, said) = (bounded(&kept.taken.shown), bounded(&kept.taken.said));
        let row = NewOverride {
            audit: kept.audit,
            command: ask.command,
            apex: &key,
            asked: OverrideWay::Serve,
            actor: ask.actor,
            by: ask.by,
            shown: &shown,
            said: &said,
        };
        if self.live.is_none() {
            // The turn judged by a read of the file. The write below compares each fact again.
            let held = self.hold_witness_stopped();
            held.map_err(|error| OverrideError::Refused(error.to_string()))?;
        }
        if let Some(next) = self.record_word(&row, ask.authority, now)? {
            let apex = ask.apex.clone().into_owned();
            return Err(OverrideError::TooMany { apex, next });
        }

        let active = noted.revision;
        let (file, serve) = match &mut version {
            Version::Row(own, _) => {
                // The row stands beside the pointer, so a power cut must not take the pointer back.
                if let Err(error) = self.generations.sync_pointer() {
                    return Err(self.fails(&row, words(error.into()), now));
                }
                let row = noted.row.as_ref();
                let serve = serve_of((&id, &key), row, &own.zone, &own.header, active.value());
                let file = NamedFile {
                    header: own.header.clone(),
                    placed: None,
                };
                (file, serve)
            }
            Version::New(new) => match self.write_next(new) {
                Ok(file) => (file, new.serve(noted.row.as_ref(), Some(active.value()))),
                Err(end) => return Err(self.fails(&row, words(end), now)),
            },
        };
        let work = Arc::new(ReleaseWork {
            command: ask.command.clone(),
            has_ended: false,
            version: Arc::clone(version.zone()),
            file: Arc::new(file),
            is_new: matches!(version, Version::New(_)),
            source: published
                .and_then(|published| shared(&published, &id).cloned())
                .unwrap_or_else(|| Arc::clone(&source)),
            room: match &mut version {
                Version::Row(..) => None,
                Version::New(new) => new.room.take().map(Arc::new),
            },
        });
        let release = SigningRelease {
            source: sizes.digest.octets(),
            serve,
            hold: noted.hold,
            served_key: noted.served.unwrap_or(ServedKey::NotServed),
            command: ask.command,
            audit: kept.audit,
        };
        // It stands before the write, so no way out of the write loses it.
        self.owe(&id, Some(Open::Release(Arc::clone(&work))));
        let rests = ask.rests.map(|rests| (rests, &id, judged_file));
        match self.end_hold(&release, &version, clock, now, rests) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(
                    command = %ask.command,
                    zone = id.as_str(),
                    %error,
                    "it is not known whether the hold of a signed zone ended, so the server asks the \
                     serial witness again"
                );
                return Err(OverrideError::NotSettled(format!(
                    "the override {}",
                    ask.command
                )));
            }
            Err(end) => {
                self.owe(&id, None);
                self.drop_file_of(&id, &work);
                return Err(self.fails(&row, words(end), now));
            }
        }
        hooks::hold_ended();
        let work = work.ended();
        self.owe(&id, Some(Open::Release(Arc::clone(&work))));
        let fresh = Fresh {
            again: Again { zone: source, head },
            compared: match &mut version {
                Version::Row(..) => None,
                Version::New(new) => new.compared.take(),
            },
        };
        let published = match &self.live {
            Some(live) => self.publish_release(live, &id, &work, Some(fresh)),
            None => Ok(()),
        };
        if let Err(end) = published {
            tracing::error!(
                command = %ask.command,
                zone = id.as_str(),
                why = words(end),
                "the hold of a signed zone ended, and the clients do not have its version yet"
            );
        } else {
            self.end_by_receipt(ask.command, now);
        }
        self.answer_to(ask.asked())?
            .ok_or_else(|| OverrideError::NotSettled(format!("the override {}", ask.command)))
    }

    /// Write the audit row. Where the write failed, the row can be there all the same, and it then
    /// gets its end at once.
    pub(super) fn record_release(
        &self,
        row: &NewOverride<'_>,
        now: UnixSeconds,
    ) -> Result<(), OverrideError> {
        self.recorded(row, self.control.record_override(row, now), now)
    }

    /// What `done`, the write of the audit row, gave.
    pub(super) fn recorded<T>(
        &self,
        row: &NewOverride<'_>,
        done: Result<T, StoreError>,
        now: UnixSeconds,
    ) -> Result<T, OverrideError> {
        let error = match done {
            Ok(done) => return Ok(done),
            Err(StoreError::OverrideOpen { apex }) => {
                return Err(OverrideError::NotSettled(format!(
                    "another override of {apex}"
                )));
            }
            Err(error) => error.to_string(),
        };
        match self.control.signing_override(row.command) {
            Ok(None) => Err(OverrideError::NotRecorded(error)),
            Ok(Some(_)) | Err(_) => Err(self.fails(row, error, now)),
        }
    }

    /// End the audit row of an override that changed nothing, for `problem`. Where the ledger does not
    /// take that, the command stays with the owner, and a later pass of the watcher ends it with words of
    /// its own. So the answer is no end yet, and the log keeps `problem`.
    pub(super) fn fails(
        &self,
        row: &NewOverride<'_>,
        problem: String,
        now: UnixSeconds,
    ) -> OverrideError {
        let command = row.command.clone();
        let end = OverrideEnd::Failed(&problem);
        if let Err(error) = self.control.end_override(row, end, now) {
            tracing::error!(
                %command,
                problem,
                "an override of a signed zone was not carried out, and its row does not say so yet"
            );
            self.owes_an_end(&command, &error.to_string());
            return OverrideError::NotSettled(format!("the override {command}"));
        }
        OverrideError::Failed { command, problem }
    }

    /// Ask `clock` for a time of a signature and run `f` with it. A clock that a server runs is held
    /// until `f` returns, and with the server stopped nothing else moves one.
    fn told<T>(
        &self,
        clock: Told<'_>,
        since: &[SigningTime],
        f: impl FnOnce(SigningTime) -> Result<T, End>,
    ) -> Result<T, End> {
        let host = match clock {
            Told::By(clock) => return self.signing_time(clock, None, since, f),
            Told::Stopped(host) => host,
        };
        let (sample, gate) = host();
        let ask = zone_store::zone_clock::Ask {
            newest_inception: None,
            since,
        };
        match stopped_moment(&self.roots.state.path, sample, gate, ask).signing {
            Ok(at) => f(at),
            Err(why @ NoSigning::Gate(Clock::Wrong)) => {
                refused(NotRenewed::NoTime(format!("{why}, {RESUME}")))
            }
            Err(why @ NoSigning::Held(_)) => refused(NotRenewed::NoTime(format!(
                "{why}. Look at the clock of the host, {RESUME}"
            ))),
            Err(NoSigning::Moved(_)) => refused(NotRenewed::NoTime(String::from(
                "the wall clock stepped while the command ran. Look at the clock of the host, and ask \
                 again",
            ))),
            Err(why) => refused(NotRenewed::Clock(why)),
        }
    }

    /// End the hold and move the row to `version`, inside one more look at the clock. The outer error
    /// says that nothing was written. The inner one says that this is not known.
    fn end_hold(
        &self,
        release: &SigningRelease<'_>,
        version: &Version,
        clock: Told<'_>,
        now: UnixSeconds,
        rests: Option<(Rests<'_>, &ZoneId, KeyFileId)>,
    ) -> Result<Result<(), StoreError>, End> {
        if let Some((_, id, judged)) = rests {
            super::rollover::hooks::before_end();
            self.still_rests(id, judged)?;
        }
        let active = release.serve.judged_in.map(Revision::new);
        let write = |last: SigningTime| {
            if !version.times().hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(NotMade::Times));
            }
            let is_good = || rests.is_none_or(|(rests, ..)| self.is_young(rests));
            match self.on_store(active, |store, basis| {
                store.release_while(release, &is_good, basis, now)
            }) {
                Ok(_) => Ok(Ok(())),
                Err(error) if wrote_nothing(&error) => refused(NotRenewed::Store(error)),
                Err(error) => Ok(Err(error)),
            }
        };
        let since = [version.since()];
        match (clock, rests) {
            // A look ends the hold, as a wait ends: the clock has to let one end, under the same lock
            // of the clock as the write.
            (Told::By(clock), Some(_)) => {
                self.signing_moment(clock, None, &since, |last, moment| {
                    match moment.wait.end() {
                        Ok(()) => write(last),
                        Err(_) => Err(End::Waits(String::from(NO_END))),
                    }
                })
            }
            (clock, _) => self.told(clock, &since, write),
        }
    }

    /// Delete the prepared file of `work`, whose hold stands. The one of the row stays.
    fn drop_file_of(&self, id: &ZoneId, work: &ReleaseWork) {
        if work.is_new {
            let header = &work.file.header;
            self.discard_prepared(id, (header.version(), header.made()));
        }
    }

    /// Go on with the end of the hold of the zone `id`. The receipt says whether the hold ended, after
    /// a proof of the row. The write itself is never done again: the person asked for it once.
    pub(super) fn settle_release(
        &self,
        live: &Live,
        id: &ZoneId,
        work: &Arc<ReleaseWork>,
    ) -> Result<(), End> {
        let mut work = Arc::clone(work);
        if !work.has_ended {
            let active = self.generations.current()?;
            self.proven_row(work.version.apex(), active)?;
            if self.decision_of(&work.command)?.is_none() {
                self.owe(id, None);
                self.drop_file_of(id, &work);
                self.end_by_receipt(&work.command, UnixSeconds::new(self.wall_now()));
                return Ok(());
            }
            work = work.ended();
            self.owe(id, Some(Open::Release(Arc::clone(&work))));
        }
        self.publish_release(live, id, &work, None)?;
        self.end_by_receipt(&work.command, UnixSeconds::new(self.wall_now()));
        Ok(())
    }

    /// Give the clients the version of the row of the zone `id`, whose hold ended. Where its file is
    /// lost, the zone waits for its signature, and a renewal goes on from the row.
    ///
    /// The turn that ended the hold has `fresh`, so it publishes the very version of the run with the
    /// difference that the run made. A later try reads the records again and puts the version on them.
    fn publish_release(
        &self,
        live: &Live,
        id: &ZoneId,
        work: &ReleaseWork,
        fresh: Option<Fresh>,
    ) -> Result<(), End> {
        let published = live.snapshot();
        let Some(zone) = shared(&published, id) else {
            return self.leaves_it(id, "the zone is gone");
        };
        let withheld = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
                return waits("the facts of the signing were not read after their last write");
            };
            let facts = held.protected();
            if !facts.knows_each_name() || !facts.is_settled(zone.apex()) {
                return self.leaves_it(id, "the zone is held again");
            }
            facts.withheld()
        };
        if let Some(stop) = zone.explicit_stop().and_then(other_stop) {
            return self.leaves_it(id, stop);
        }
        let active = self.generations.current()?;
        let row = self.proven_row(zone.apex(), active)?;
        let (again, version, compared) = match fresh {
            Some(Fresh { again, compared }) => (again, Arc::clone(&work.version), compared),
            None => {
                let again = self.source_again(id)?;
                hooks::digested();
                let version = Zone::clone(&again.zone).with_form_of(&work.version);
                (again, Arc::new(version), None)
            }
        };
        let is_it = names(row.as_ref(), &work.file.header)
            && version.served_soa().serial == work.version.served_soa().serial;
        let filed = match is_it {
            true => self.rename_next(&version, &work.file)?,
            false => {
                self.lose(id, zone.apex())?;
                Filed::Lost
            }
        };
        let next = match filed {
            Filed::Lost => Arc::clone(&again.zone),
            Filed::Named | Filed::Waits => version,
        };
        let open = match filed {
            Filed::Waits => Some(Open::Rename(Arc::clone(&work.file))),
            Filed::Named | Filed::Lost => None,
        };
        let seen = (&*published, &*withheld);
        self.publish_again(live, seen, &again, (&next, filed, open), compared)
    }

    /// Give the clients the zone of `again` as `next`, in the set of `published`, once each step that says
    /// what the zone serves is durable. `open` is what its file still needs. The stop of the zone goes
    /// after the clients have it.
    pub(super) fn publish_again(
        &self,
        live: &Live,
        (published, withheld): Seen<'_>,
        again: &Again,
        (next, filed, open): (&Arc<Zone>, Filed, Option<Open>),
        compared: Option<Compared>,
    ) -> Result<(), End> {
        let id = again.zone.id();
        // Its own room is the one that it takes now.
        self.leave_room_but(Some(id));
        let set = self.set_of(published, next);
        self.leave_room_but(None);
        let set = set.map_err(End::Waits)?.with_withheld(withheld);
        let own = compared.map(|compared| [(id.clone(), compared)]);
        let (zones, emptied) = match &own {
            Some(own) if filed != Filed::Lost => self.listed(set, PublishedAs::Versions(own, &[])),
            _ => {
                hooks::digested();
                self.listed(set, PublishedAs::Generation)
            }
        };
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        if filed != Filed::Lost {
            self.renewal_marks.found(id);
        }
        self.owe(id, open);
        self.runs_again(id, again, self.head(id));
        emptied.log(*self);
        self.end_what_serves(live);
        Ok(())
    }

    /// The version of the zone `id` cannot go to the clients in this process, for `why`. Its row and its
    /// file stand, so the next start judges it.
    fn leaves_it(&self, id: &ZoneId, why: &str) -> Result<(), End> {
        tracing::warn!(
            zone = id.as_str(),
            why,
            "the hold of a signed zone ended, and its version waits for the next start"
        );
        self.owe(id, None);
        Ok(())
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
