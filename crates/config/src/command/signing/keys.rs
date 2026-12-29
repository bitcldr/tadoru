//! A change of the key file of one zone, with the version that the new keys sign.
//!
//! One decision holds both. The new file and the new version are on the disk before it, and each
//! error up to there drops them. From the decision on the change goes forward: the key file gets its
//! place, then the row of the zone moves, and then the clients get the version. Only its own zone
//! waits meanwhile, so an open change is work of the zone ([`Open::Keys`]), and no bar of each writer.
//!
//! In a hold the zone serves nothing, so the change is the file alone, with no version and no clock.
//! A zone with no signing policy can get a key file that waits for one. It is the file alone too, and
//! the zone answers and takes changes meanwhile.
//!
//! The row of the ledger has the result before the decision, because the change names it from its
//! first write on. So a repeat of the command gets the same answer after each later change.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use settings::error::ConfigError;
use signer::{KeyFile, KeyFileId, RolloverState, StoredKey};
use state::{
    ApexText, BaseRow, DecisionKind, DecisionResult, KeysKind, KeysRow, NewDecision, Outcome,
    SignedFact, SigningDecision, SigningTarget, StoreError, TargetRollover, TargetRow, TargetState,
    WitnessRow,
};
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};
use zone::signed_file::Change;
use zone::{Compared, ContentDigest, SigningPolicy, Zone, ZoneId};

use super::admission::{NoPass, Room};
use super::end::{self, Prepared};
use super::guard::{Candidate, Protected, meta_of};
use super::import::FirstWrite;
use super::import::says_in_place;
use super::next_keys::{self, Ended, NextFile};
use super::on::SignOnError;
use super::renew::{End, Filed, NotRenewed, Read, not_made, refused, shared, waits};
use super::rollover::start::role_word;
use super::rollover::{Grounds, Rests};
use super::run::{self, RunInput, Same, SizeKey, SourceKey};
use super::serial_room::Signs;
use super::turn::{OldDsGone, Turn};
use super::unsettled::Open;
use super::version::{NamedFile, NewVersion, NotMade, Sources, keys_fit};
use super::walk::{Waits, is_settled};
use crate::command::applying::Purpose;
use crate::command::journal::updates::Head;
use crate::command::witness::{apex_key, system_time};
use crate::command::{
    CommandError, ConfigManager, Finished, KeyFileFault, KeyFiles, Locked, RetiredName,
};

pub(super) mod brought;
mod serve;

pub(in crate::command) use brought::{Brings, Brought};

/// The words of the row of a change of keys.
const SUMMARY: &str = "change the keys of zone";

/// What a change of the keys of a zone asks for.
pub(in crate::command) struct NewKeys<'a> {
    pub(in crate::command) command: CommandId,
    pub(in crate::command) origin: ChangeOrigin,
    /// Who asks, for the row of the command.
    pub(in crate::command) acting: tadoru_core::Acting,
    pub(in crate::command) zone: ZoneId,
    /// What the person asked for, for the list of such changes.
    pub(in crate::command) kind: KeysKind,
    /// What the caller asks for, in words with nothing of a key. A repeat of the command with other
    /// words is refused.
    pub(in crate::command) what: &'a str,
    /// The key file in place, which this change keeps under a retired name. It need not read. `None`
    /// is for a zone with no key file, and for a new file with each private key of the one in place,
    /// which goes over it. Each other change with `None` is refused.
    pub(in crate::command) retires: Option<KeyFileId>,
    /// What a step of a rollover rests on, which is looked at again with the decision.
    pub(in crate::command) rests_on: Option<Rests>,
    /// The word of the person who asks that the old DS records of the name are gone. Only a first
    /// signature after an end of the signing needs it.
    pub(in crate::command) old_ds: Option<OldDsGone>,
    /// Refuses where the caller has no right to the change now. It is asked first under each lock of the
    /// change, so nothing of the key files goes to a caller who lost the right.
    pub(in crate::command) asks: &'a dyn Fn() -> Result<(), CommandError>,
    /// Whether the zone has no signing policy, so the key file waits for one. Any other change of such
    /// a zone is refused.
    pub(in crate::command) is_alone: bool,
    /// Refuses where the reason for the change is gone. It is asked under the lock of the applier
    /// each time that the change starts from a base, before anything is written.
    pub(in crate::command) judge: &'a mut dyn FnMut(&KeyBase<'_>) -> Result<(), CommandError>,
    /// Makes the new file for a base that `judge` took, once for each base. A new key is another one
    /// at each call, so a version that the first one signed fits no second one. The turns of one change
    /// keep the file while its base stands.
    pub(in crate::command) make: &'a mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    /// The leave for the row of the change, which is its first write. Without it the change is
    /// [`CommandError::TooLate`], and nothing of it is written.
    pub(in crate::command) first_write: Option<&'a FirstWrite>,
}

/// Which command a row with a new key file is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receipt {
    /// A save, which has a revision.
    Save,
    /// A change of the keys alone.
    Keys,
}

/// What a new key file starts from.
pub(in crate::command) struct KeyBase<'k> {
    pub(in crate::command) apex: &'k dns_proto::Name<'k>,
    /// The revision that the new file must have.
    pub(in crate::command) revision: u64,
    /// The identity of the key file in place, also of one that does not read.
    pub(in crate::command) from: Option<KeyFileId>,
    /// The keys in place. `None` where the zone has none, or where the file that goes does not read.
    pub(in crate::command) current: Option<&'k KeyFile>,
}

/// What a change of keys made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct KeysChanged {
    /// The key file of the zone now.
    pub(in crate::command) key: KeyFileId,
    /// The serial of the version that it signed first, or `None` for a zone in a hold.
    pub(in crate::command) serial: Option<u32>,
}

/// How far an open change of keys came.
#[derive(Debug, Clone)]
pub(super) enum Stage {
    /// The write of the decision has no known end, with why.
    Deciding(String),
    /// It is decided, and its steps go on.
    Walking,
    /// Its steps ended. The clients can lack its version, and the ledger its result.
    Publishing,
    /// Its row moved and the ledger has its result. The clients can lack its version.
    Serving,
    /// The clients have what they get. The ledger, a cleanup and the file of the version can be owed.
    Result(FileOwed),
    /// It has no decision, and its files or its row still go, for this reason.
    Dropping(String),
}

/// What the file of a version that serves still needs.
#[derive(Debug, Clone)]
pub(super) enum FileOwed {
    Nothing,
    /// The rename to the name of the committed one.
    Rename(Arc<Zone>, Arc<NamedFile>),
}

/// An open change of keys. A start leaves one too, and then no version of it is in memory.
#[derive(Debug, Clone)]
pub(super) struct KeyWork {
    pub(super) command: CommandId,
    pub(super) stage: Stage,
    apex: Vec<u8>,
    files: Ended,
    /// Whether the change has a version. One of a zone in a hold has none.
    signs: bool,
    pub(super) grounds: Grounds,
    /// Whether the change brings its key file alone, to a zone that is neither signed nor held.
    pub(super) is_alone: bool,
    /// Whether the row of the zone is proven to name the version. The decision that says so can go
    /// before the clients have the version.
    has_moved: bool,
    /// The place of the zone in its journal before this change stopped it, where it did.
    head: Option<Head>,
    /// The new version, from its making to its publication. A change that a start left gets it back
    /// from its file.
    made: Option<Arc<MadeByKeys>>,
}

#[derive(Debug)]
struct MadeByKeys {
    version: Arc<Zone>,
    file: Arc<NamedFile>,
    /// The zone in the set of the clients.
    source: Arc<Zone>,
    /// The digest of `source`, where a look of the change gave it.
    digest: Option<ContentDigest>,
    /// The difference from `source`, where the run gave it.
    compared: Option<(ZoneId, Compared)>,
    /// The octets of `source`, after a large run.
    before: Option<usize>,
    /// The share of the version in the memory, which goes back with this.
    _room: Option<Room>,
}

impl KeyWork {
    /// How many records more than the zone that serves the new version has, while the clients do
    /// not have it.
    pub(super) fn adds(&self) -> usize {
        self.made.as_ref().map_or(0, |made| {
            let served = made.source.served_count();
            made.version.served_count().saturating_sub(served)
        })
    }

    /// Whether a whole version is in memory for it.
    pub(super) fn has_a_version(&self) -> bool {
        self.made.is_some()
    }

    /// The digest of the source `zone`, where the version was made from this very one. A zone from
    /// anywhere else needs its own proof.
    pub(super) fn digest_of(&self, zone: &Arc<Zone>) -> Option<ContentDigest> {
        let made = self.made.as_ref()?;
        made.digest.filter(|_| Arc::ptr_eq(&made.source, zone))
    }

    /// Whether its version is in its file alone.
    fn lacks_its_version(&self) -> bool {
        self.signs && self.made.is_none()
    }

    /// The change of `decision` that a start could not end, with the zone that waits for it.
    pub(super) fn left(decision: &SigningDecision) -> Option<(ZoneId, Self)> {
        let target = &decision.targets.first()?.target;
        let work = Self {
            command: decision.head.command.clone(),
            stage: Stage::Walking,
            apex: target.apex.clone(),
            files: Ended {
                from: target.key_before.map(KeyFileId::from_octets),
                to: target.key_after.map(KeyFileId::from_octets),
            },
            signs: matches!(target.row, TargetRow::Signed(_)),
            grounds: Grounds::left(decision),
            is_alone: target.is_key_alone(),
            has_moved: false,
            head: None,
            made: None,
        };
        Some((ZoneId::new(target.zone_or_empty()).ok()?, work))
    }

    /// The change at `stage`. Its version goes once the clients have it, or once it is dropped.
    pub(super) fn at(&self, stage: Stage) -> Option<Open> {
        let keeps = !matches!(stage, Stage::Result(_) | Stage::Dropping(_));
        Some(Open::Keys(Arc::new(Self {
            stage,
            made: self.made.clone().filter(|_| keeps),
            ..self.clone()
        })))
    }

    /// The change with a row that is proven to name its version.
    pub(super) fn moved(self) -> Self {
        Self {
            has_moved: true,
            ..self
        }
    }

    fn with(&self, made: MadeByKeys) -> Open {
        Open::Keys(Arc::new(Self {
            made: Some(Arc::new(made)),
            ..self.clone()
        }))
    }
}

/// What the zone of a change has before it.
struct Before {
    zone: Arc<Zone>,
    /// What the records of `zone` were made from, by which a turn keeps their digest.
    source: SourceKey,
    row: Option<WitnessRow>,
    active: Option<Revision>,
    gets: Gets,
    current: Option<KeyFile>,
    from: Option<KeyFileId>,
    /// The key file of the last signed version, for the look at a prepared file.
    retired: Option<RetiredName>,
}

/// What a zone gets beside its new key file, with what each needs.
enum Gets {
    /// A version that the new keys sign.
    Version(Read),
    /// Nothing, because its name is held.
    InHold(SigningPolicy),
    /// Nothing, because it has no signing policy yet.
    Alone,
}

impl Gets {
    fn policy(&self) -> Option<&SigningPolicy> {
        match self {
            Self::Version(read) => Some(&read.policy),
            Self::InHold(policy) => Some(policy),
            Self::Alone => None,
        }
    }
}

/// The key file that a change of it starts from.
struct InPlace {
    current: Option<KeyFile>,
    from: Option<KeyFileId>,
    retired: Option<RetiredName>,
}

/// The new key file of a change, from one turn to the next.
#[derive(Default)]
struct KeptFile(Option<(Option<KeyFileId>, Arc<KeyFile>)>);

impl KeptFile {
    /// The file for `base`: the one that an earlier turn made for it, or a new one of `make`.
    fn of(
        &mut self,
        base: &KeyBase<'_>,
        make: &mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    ) -> Result<Arc<KeyFile>, CommandError> {
        if let Some((from, file)) = &self.0
            && (*from, file.revision()) == (base.from, base.revision)
        {
            return Ok(Arc::clone(file));
        }
        let file = Arc::new(make(base)?);
        self.0 = Some((base.from, Arc::clone(&file)));
        Ok(file)
    }
}

/// The version that the new keys sign, before it has a file.
struct Signed {
    new: Box<NewVersion>,
    /// The digest of its source.
    digest: ContentDigest,
    newest_inception: Option<std::time::SystemTime>,
}

impl ConfigManager {
    /// Give the zone of `ask` a new key file, and the version that it signs. A command that the
    /// ledger knows gets the answer of its first run, also while another change bars each writer. A
    /// zone that is too large for one turn is signed with no lock, and the next turn takes the version.
    ///
    /// # Errors
    ///
    /// A refusal, with nothing left of the change. [`CommandError::NotSettled`] where a step has no
    /// known end: the change goes on with a later try, and a repeat of the command gets its answer.
    pub(in crate::command) fn change_keys(
        &self,
        mut ask: NewKeys<'_>,
    ) -> Result<KeysChanged, CommandError> {
        let mut kept = KeptFile::default();
        self.in_turns(|guard, turn| {
            let applying = self.hold_by(guard, Purpose::Command)?;
            applying.locked().change_keys(&mut ask, &mut kept, turn)
        })
    }

    /// The refusal of a change of the keys of `id`, for `end`.
    pub(super) fn keys_stay(&self, id: &ZoneId, end: End) -> CommandError {
        match end {
            End::Refused(why) => self.keys_refused(id, &why.to_string()),
            End::Waits(why) => CommandError::Storage(StoreError::Failed {
                operation: "changing the keys of a zone",
                problem: format!("zone {id}: {why}"),
            }),
        }
    }

    /// The answer of the ledger to `command`, where it is a change of the keys of `zone` of the kind
    /// `receipt`, for the same question.
    fn receipt_of(
        &self,
        (command, zone, asked): (&CommandId, &ZoneId, (KeysKind, &str)),
        receipt: Receipt,
    ) -> Result<Option<Result<KeysChanged, CommandError>>, CommandError> {
        let Some(row) = self.control.answer_of(command, Again::Never)? else {
            return Ok(None);
        };
        // The first run found all in place while this one was on its way. The caller asks for that row.
        if row.revision.is_none() && row.summary == says_in_place(zone, asked.1) {
            return Ok(Some(Err(CommandError::NotARevision { id: row.id })));
        }
        let kind = match row.revision {
            Some(_) => Receipt::Save,
            None => Receipt::Keys,
        };
        let keys = KeysRow::of(&row)
            .filter(|_| kind == receipt)
            .filter(|keys| keys.zone == zone.as_str() && (keys.kind, &*keys.what) == asked);
        let Some(keys) = keys else {
            return Ok(Some(Err(self.keys_refused(
                zone,
                "this command id names another command. Send the change with an id of its own",
            ))));
        };
        Ok(Some(match row.state {
            CommandState::Activated => Ok(KeysChanged {
                key: KeyFileId::from_octets(keys.key),
                serial: keys.serial,
            }),
            CommandState::Failed => Err(CommandError::AlreadyFailed {
                id: row.id,
                problem: row
                    .problem
                    .unwrap_or_else(|| String::from("no reason was recorded")),
            }),
            _ => Err(CommandError::NotSettled { command: row.id }),
        }))
    }

    pub(super) fn keys_refused(&self, id: &ZoneId, why: &str) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(meta_of(id)),
            "signing",
            format!("belongs to zone {id}, whose keys do not change: {why}"),
        ))
    }
}

impl Locked<'_> {
    /// One turn of [`ConfigManager::change_keys`]. [`CommandError::Busy`] where it asks for work with no
    /// lock, and then nothing of the change is written.
    fn change_keys(
        &self,
        ask: &mut NewKeys<'_>,
        kept: &mut KeptFile,
        turn: &Turn<'_>,
    ) -> Result<KeysChanged, CommandError> {
        (ask.asks)()?;
        if let Some(answer) = self.key_receipt(ask)? {
            return answer;
        }
        if let Some(command) = self.owner().bar() {
            return Err(CommandError::NotSettled { command });
        }
        let (kind, what, retires) = (ask.kind, ask.what, ask.retires);
        let (command, id) = (ask.command.clone(), ask.zone.clone());
        let (origin, acting) = (ask.origin.clone(), ask.acting.clone());
        let rests_on = ask.rests_on.clone();
        let now = UnixSeconds::new(self.wall_now());
        let refused = |end| self.keys_stay(&id, end);
        self.settle_zone(&id)?;
        let files = self.key_files_open().map_err(refused)?;
        let files = &*files;
        // A step of a rollover learns here that the file which it retires is another one, before
        // anything of the zone is touched. It then needs another look, and it is no fault of the zone.
        if rests_on.is_some()
            && retires.is_some()
            && let Ok(from) = files.current(&id)
            && from != retires
            && let Some(published) = self.live.as_ref().map(|live| live.snapshot())
            && let Some(zone) = shared(&published, &id)
        {
            (ask.judge)(&KeyBase {
                apex: zone.apex(),
                revision: 0,
                from,
                current: None,
            })?;
        }
        let zone = (&id, ask.is_alone);
        let before = self.before_keys(zone, files, retires).map_err(refused)?;
        let (apex, from) = (before.zone.apex(), before.from);
        let revision = files
            .next_revision(&id, apex, before.retired.as_ref().and(from))
            .map_err(|fault| refused(fault_of(fault)))?;
        let base = KeyBase {
            apex,
            revision,
            from,
            current: before.current.as_ref(),
        };
        (ask.judge)(&base)?;
        if let Gets::Version(_) = &before.gets {
            // Before the change makes a key. The version asks the clock again.
            let zone = &before.zone;
            self.may_sign_now()
                .and_then(|()| self.may_sign_first(zone, Signs::Server, ask.old_ds.as_ref()))
                .and_then(|()| self.prove_the_place(&id, apex, turn))
                .map_err(refused)?;
        }
        let file = kept.of(&base, &mut *ask.make)?;
        if file.apex() != apex || file.revision() != revision {
            return Err(self.keys_refused(&id, "the new key file is not one of this change"));
        }
        takes_no_key(
            (&id, before.current.as_ref()),
            before.retired.as_ref(),
            &file,
        )
        .map_err(refused)?;
        // A zone in a hold gets no version, so nothing after this compares the two.
        if let Some(policy) = before.gets.policy() {
            keys_fit(&file, policy).map_err(|why| refused(not_made(why)))?;
        }
        if !self.unsettled().takes_keys() {
            let why = "too many changes of keys are not at their end";
            return Err(refused(End::Waits(String::from(why))));
        }
        let mut signed = match &before.gets {
            Gets::Version(read) => Some(self.signed_by(ask, read, &file, turn)?),
            Gets::InHold(_) | Gets::Alone => None,
        };
        let done = KeysChanged {
            key: file.identity(),
            serial: signed.as_ref().map(|signed| serial_of(&signed.new)),
        };
        let digest = match (&signed, &before.gets) {
            (Some(signed), _) => Some(signed.digest),
            (None, Gets::InHold(policy)) => {
                Some(self.digest_in_hold((&before.zone, &before.source), policy, &file, turn)?)
            }
            (None, _) => None,
        };
        let step = match &rests_on {
            Some(rests) => rests.step(&file).map_err(refused)?,
            None => None,
        };
        let target = target_of(&before, (&file, step), signed.as_ref(), digest);

        let zone = (before.zone.as_ref(), before.retired.as_ref());
        let Some(row) = row_of((kind, what), zone, &file, &done) else {
            return Err(self.keys_refused(&id, "a DS record can name no key of the new key file"));
        };
        let summary = summary_of(&id, &file);
        let mut work = KeyWork {
            command: command.clone(),
            stage: Stage::Walking,
            apex: target.apex.clone(),
            files: Ended {
                from,
                to: Some(done.key),
            },
            signs: signed.is_some(),
            grounds: Grounds::of(rests_on.as_ref(), &self.renewal_marks.old_seen),
            is_alone: target.is_key_alone(),
            has_moved: false,
            head: None,
            made: None,
        };
        let drops = |work: &KeyWork, error: CommandError| {
            let why = self.recorded_words(&error);
            // A repeat finds the row with no end then, so this call gives the same answer.
            Err(match self.drop_keys(&id, work, why, now) {
                true => error,
                false => CommandError::NotSettled {
                    command: command.clone(),
                },
            })
        };
        if ask.first_write.is_some_and(|leave| !leave.begins()) {
            return Err(CommandError::TooLate);
        }
        let recorded = self
            .control
            .record_keys(&command, &origin, &acting, &summary, &row, now);
        match recorded {
            Ok(Outcome::Recorded(())) => {}
            // The lock is held since the look above, so only another process wrote it.
            Ok(Outcome::AlreadyRecorded(recorded)) => {
                return Err(CommandError::Unfinished {
                    id: recorded.id,
                    state: recorded.state,
                });
            }
            // A row that landed all the same must not wait for an end that never comes. Where the
            // ledger does not say it, the next start ends such a row.
            Err(error) => match self.control.get(&command) {
                Ok(Some(_)) => return drops(&work, error.into()),
                Ok(None) | Err(_) => return Err(error.into()),
            },
        }
        match self.fill_keys(&before, &file, signed.as_mut(), files) {
            Ok(made) => work.made = made,
            Err(end) => return drops(&work, refused(end)),
        }
        // Right before the decision, so each failure from here on ends this row with the command.
        if let Some(gone) = ask.old_ds.as_ref().filter(|_| signed.is_some())
            && let Err(error) = self.keep_answer(gone, now)
        {
            return drops(&work, error.into());
        }
        let decision = NewDecision {
            command: command.clone(),
            kind: DecisionKind::Keys,
            targets: vec![target],
        };
        // It stands before the write, so no way out of the write loses it.
        self.owe(&id, work.at(Stage::Deciding(String::new())));
        match self.decide_keys(&decision, (&before, &file), signed.as_ref(), rests_on, now) {
            Ok(Ok(())) => self.owe(&id, work.at(Stage::Walking)),
            Ok(Err(error)) => match self.keys_decided(&work, now) {
                Ok(true) => self.owe(&id, work.at(Stage::Walking)),
                Ok(false) => return drops(&work, error.into()),
                Err(Waits(problem)) => {
                    tracing::error!(
                        command = command.as_str(),
                        %error,
                        problem,
                        "it is not known whether a change of keys is decided, so its zone takes no \
                         other change until the serial witness says it"
                    );
                    self.owe(&id, work.at(Stage::Deciding(error.to_string())));
                    return Err(CommandError::NotSettled { command });
                }
            },
            Err(end) => return drops(&work, refused(end)),
        }
        match self.settle_keys(&id) {
            Ok(_) => {}
            Err(End::Waits(why)) => tracing::error!(
                command = command.as_str(),
                zone = id.as_str(),
                why,
                "a change of keys is not at its end, and its zone takes no other change until then"
            ),
            Err(end @ End::Refused(_)) => return Err(refused(end)),
        }
        let repeat = (&command, &id, (kind, what));
        self.receipt_of(repeat, Receipt::Keys)?
            .unwrap_or(Err(CommandError::NotSettled {
                command: command.clone(),
            }))
    }

    /// The answer to `ask` where the ledger knows its command, or `None` for a new one. It reads the
    /// ledger alone.
    fn key_receipt(
        &self,
        ask: &NewKeys<'_>,
    ) -> Result<Option<Result<KeysChanged, CommandError>>, CommandError> {
        self.receipt_of(
            (&ask.command, &ask.zone, (ask.kind, ask.what)),
            Receipt::Keys,
        )
    }

    /// End what the zone `id` owes from an earlier call, before another change of it.
    pub(super) fn settle_zone(&self, id: &ZoneId) -> Result<(), CommandError> {
        match self.settle_open(id) {
            Ok(()) | Err(End::Refused(_)) => Ok(()),
            Err(end) => Err(match self.unsettled().command_of(id) {
                Some(command) => CommandError::NotSettled { command },
                None => self.keys_stay(id, end),
            }),
        }
    }

    fn key_files_open(&self) -> Result<Box<dyn KeyFiles>, End> {
        match &self.key_files {
            Some(open) => open().map_err(fault_of),
            None => refused(NotRenewed::NoKeys),
        }
    }

    /// The zone `id` with its key file, where a change of its keys can start. `retires` is the file
    /// that gets a retired name. `is_alone` is for a zone with no signing policy, and for no other one.
    fn before_keys(
        &self,
        (id, is_alone): (&ZoneId, bool),
        files: &dyn KeyFiles,
        retires: Option<KeyFileId>,
    ) -> Result<Before, End> {
        let active = self.generations.current()?;
        let published = self.live.as_ref().map(|live| live.snapshot());
        let (zone, source) = match &published {
            Some(published) => {
                if active != Some(published.revision) {
                    return waits("another revision serves than the one that the pointer names");
                }
                let Some(zone) = shared(published, id) else {
                    return refused(NotRenewed::NotSigned);
                };
                (Arc::clone(zone), SourceKey::Served(Same::of(zone)))
            }
            None => self.before_a_start(id, active)?,
        };
        if !Candidate::Zone(&zone).is_primary() {
            return refused(NotRenewed::NotSigned);
        }
        let policy = zone.overrides().signing().cloned();
        if policy.is_none() != is_alone {
            return refused(NotRenewed::NotSigned);
        }
        let apex = zone.apex();
        let (protected, row) = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
                return waits("the rows of the serial witness are not known");
            };
            (held.protected(), held.row_at(&apex_key(apex)).cloned())
        };
        let is_held = protected.is_held(apex);
        if !protected.knows_each_name()
            || protected.is_changing(apex)
            || protected.owed().has_files(&apex_key(apex), id.as_str())
            || !(is_held || protected.is_settled(apex))
        {
            return refused(NotRenewed::NotSettled);
        }
        if let Some(reason) = zone.explicit_stop().filter(|_| !is_held) {
            return refused(NotRenewed::Stopped(Arc::from(reason)));
        }
        // A version comes for a name that was signed, and for a held one only the way out of the hold.
        if is_alone && (is_held || protected.was_served_signed(apex)) {
            return refused(NotRenewed::NotSettled);
        }
        let InPlace {
            current,
            from,
            retired,
        } = self.in_place((id, apex), files, retires, &protected)?;
        let gets = match policy {
            None => Gets::Alone,
            Some(policy) if is_held => Gets::InHold(policy),
            Some(policy) => match published {
                Some(published) => Gets::Version(Read {
                    zone: Arc::clone(&zone),
                    policy,
                    row: row.clone(),
                    active,
                    published,
                }),
                None => return waits("no server runs, and only a server signs"),
            },
        };
        Ok(Before {
            zone,
            source,
            row,
            active,
            gets,
            current,
            from,
            retired,
        })
    }

    /// The zone `id` with the server stopped, after the looks at what only a start ends.
    fn before_a_start(
        &self,
        id: &ZoneId,
        active: Option<Revision>,
    ) -> Result<(Arc<Zone>, SourceKey), End> {
        let ended = |why: SignOnError| End::Waits(why.to_string());
        let Some(revision) = active else {
            return refused(NotRenewed::NotSigned);
        };
        let apex = self.declares(id).map_err(ended)?.declared.apex;
        self.nothing_for_a_start(id, &apex).map_err(ended)?;
        self.zone_of_a_start(id, &apex, revision).map_err(ended)
    }

    /// What stands at the key file of the zone `id` at `apex`, where a change of it can start.
    /// `retires` is the file that gets a retired name. A file that does not read needs one.
    fn in_place(
        &self,
        (id, apex): (&ZoneId, &dns_proto::Name<'_>),
        files: &dyn KeyFiles,
        retires: Option<KeyFileId>,
        protected: &Protected,
    ) -> Result<InPlace, End> {
        // A prepared file that nothing names goes first, or no new one gets its name.
        if files.next(id) != Ok(None)
            && let NextFile::Stays(why) =
                next_keys::drop_next(files, protected, id, None).map_err(fault_of)?
        {
            return refused(NotRenewed::File(format!(
                "a prepared key file of another change is there and stays: {why}. It can be the \
                 only copy of a key. If nothing needs it, stop the server, move {}/{id}/{} out of the \
                 state directory, keep it, and start again",
                super::lost::KEYS_DIR,
                next_keys::NEXT,
            )));
        }
        let read = files.read(id, apex);
        let (current, from) = match (read, retires) {
            (Ok(current), None) => {
                let from = current.as_ref().map(KeyFile::identity);
                (current, from)
            }
            (Err(fault), None) => return refused(keeps_file(id, Some(fault))),
            // The file goes as it is, also where it is damaged. Its identity comes from its octets.
            (read, Some(named)) => {
                if files.current(id).map_err(fault_of)? != Some(named) {
                    return refused(NotRenewed::KeyChanged);
                }
                (read.ok().flatten(), Some(named))
            }
        };
        // Another file than the one of the last version can be of a person, and only an override
        // says that the zone goes on with it.
        let served = protected.served_key(apex);
        if !protected.is_held(apex) && served.is_some() && served != from {
            return refused(NotRenewed::KeyChanged);
        }
        if let (None, Some(from)) = (retires, from) {
            self.refuse_ended_key((id, apex), from)?;
        }
        let retired = match retires {
            Some(named) => Some(files.retired_name(id, apex, named).map_err(fault_of)?),
            None => None,
        };
        Ok(InPlace {
            current,
            from,
            retired,
        })
    }

    /// The version that `file` signs for `command`, judged as a renewal judges its own. Nothing of it
    /// is on the disk.
    fn signed_by(
        &self,
        ask: &NewKeys<'_>,
        read: &Read,
        file: &Arc<KeyFile>,
        turn: &Turn<'_>,
    ) -> Result<Signed, CommandError> {
        let signed = self.signed_in(ask, read, file, turn);
        match signed.map_err(|end| self.keys_stay(read.zone.id(), end))? {
            Ok(Some(signed)) => Ok(signed),
            Ok(None) => Err(CommandError::Busy),
            Err(stop) => Err(stop.into()),
        }
    }

    /// The digest of the source of a held zone, which gets no version. A large zone is read with no
    /// lock.
    ///
    /// # Errors
    ///
    /// [`CommandError::Busy`] where the turn asks for it.
    fn digest_in_hold(
        &self,
        (zone, source): (&Arc<Zone>, &SourceKey),
        policy: &SigningPolicy,
        file: &KeyFile,
        turn: &Turn<'_>,
    ) -> Result<ContentDigest, CommandError> {
        let size = SizeKey {
            source: source.clone(),
            shape: file.shape(),
            denial: policy.denial(),
        };
        match turn.sizes(size, zone) {
            Some(sizes) => Ok(sizes.digest),
            None => Err(CommandError::Busy),
        }
    }

    /// The outer error refuses the change. The inner one is the stop, and `None` says that the turn
    /// asks for work with no lock.
    fn signed_in(
        &self,
        ask: &NewKeys<'_>,
        read: &Read,
        file: &Arc<KeyFile>,
        turn: &Turn<'_>,
    ) -> Result<Result<Option<Signed>, NoPass>, End> {
        let zone = &read.zone;
        let is_filed = self.settle_next(read)?;
        let Some(clock) = self.signing_clock.get() else {
            return refused(NotRenewed::ClockStopped);
        };
        let served = zone.signature_times(system_time(self.wall_now()));
        let newest_inception = served.map(|times| times.newest_inception);
        let key = SourceKey::Served(Same::of(zone));
        let size = SizeKey {
            source: key.clone(),
            shape: file.shape(),
            denial: read.policy.denial(),
        };
        let Some(sizes) = turn.sizes(size, zone) else {
            return Ok(Ok(None));
        };
        let (size, digest) = (sizes.size, sizes.digest);
        // A signed zone can change its keys at any size, or it keeps a key that is not safe any more.
        // The start of a rollover on its day is no such change, and it adds a record.
        let served = match (zone.signed(), &ask.rests_on) {
            (Some(_), Some(Rests::Ready(_))) => 0,
            (Some(_), _) => usize::MAX,
            (None, _) => zone.served_count(),
        };
        Sources::takes(file, &read.policy, &size, served).map_err(not_made)?;
        sizes.takes.map_err(|error| not_made(error.into()))?;
        let room = read
            .published
            .zones
            .room_for_version(zone.id(), size.records);
        if let Err(error) = room {
            return refused(NotRenewed::NoRoom(error.to_string()));
        }
        if !self.unsettled().takes_a_row() {
            return waits("too many signed zones wait for the write of their row");
        }
        let at = self.signing_time(clock, newest_inception, &[], Ok)?;
        let stops = || self.closing.load(Ordering::SeqCst) || self.admission.is_stopping();
        let input = RunInput {
            key,
            source: Arc::clone(zone),
            served: zone.signed().is_some().then(|| Arc::clone(zone)),
            before: Some(Arc::clone(zone)),
            old: None,
            row: read.row.clone(),
            keys: Arc::clone(file),
            policy: read.policy.clone(),
            scheme: zone
                .overrides()
                .serial()
                .unwrap_or_else(|| read.published.server.zone_defaults().serial()),
            is_filed,
            asked: None,
            change: Change::Decision {
                command: String::from(ask.command.as_str()),
            },
            size,
        };
        let header = input.header();
        let run = match turn.version(input, &at, &stops) {
            Ok(Some(run)) => run,
            Ok(None) => return Ok(Ok(None)),
            Err(stop) => return Ok(Err(stop)),
        };
        let (outcome, signed_at, room) = run.into_parts();
        if matches!(outcome, run::Outcome::Same) {
            return refused(NotRenewed::File(String::from(
                "the new keys change nothing that is served",
            )));
        }
        let new = NewVersion::of(outcome, signed_at, header, room)?;
        let set = self.set_of(&read.published, &new.zone);
        set.map_err(|error| End::Refused(NotRenewed::NotTaken(error)))?;
        Ok(Ok(Some(Signed {
            new,
            digest,
            newest_inception,
        })))
    }

    /// Put the version and the key file on the disk, and make the pointer durable that the row will
    /// stand beside.
    fn fill_keys(
        &self,
        before: &Before,
        file: &KeyFile,
        signed: Option<&mut Signed>,
        files: &dyn KeyFiles,
    ) -> Result<Option<Arc<MadeByKeys>>, End> {
        let zone = &before.zone;
        let made = match signed {
            None => None,
            Some(Signed { new, digest, .. }) => Some(Arc::new(MadeByKeys {
                digest: Some(*digest),
                file: Arc::new(self.write_next(new)?),
                version: Arc::clone(&new.zone),
                source: Arc::clone(zone),
                compared: new
                    .compared
                    .take()
                    .map(|compared| (zone.id().clone(), compared)),
                before: new.before.take().map(|(_, octets)| octets),
                _room: new.room.take(),
            })),
        };
        let prepared = files.prepare(zone.id(), zone.apex(), before.from, file);
        if prepared.map_err(fault_of)? != file.identity() {
            return waits("the prepared key file is not the one of this change");
        }
        self.generations.sync_pointer()?;
        Ok(made)
    }

    /// Write `decision`, which gives the zone `file`. A version goes in under one more look at the
    /// clock, at which it still holds. So does what the step of a rollover rests on, and no look takes
    /// that back until the write returned. The outer error says that nothing was written.
    fn decide_keys(
        &self,
        decision: &NewDecision,
        (before, file): (&Before, &KeyFile),
        signed: Option<&Signed>,
        rests_on: Option<Rests>,
        now: UnixSeconds,
    ) -> Result<Result<(), StoreError>, End> {
        let apex = apex_key(before.zone.apex());
        let fact = match &rests_on {
            Some(rests) => Some(rests.fact(&apex, file)?),
            None => None,
        };
        let write = |is_good: &dyn Fn() -> bool| {
            self.on_store(before.active, |store, basis| match fact {
                Some(fact) => store.decide_resting(decision, fact, is_good, basis, now),
                None => store.decide(decision, basis, now),
            })
        };
        let Some(signed) = signed else {
            return match rests_on {
                // A zone in a hold takes no step of a rollover.
                Some(_) => refused(NotRenewed::NotSettled),
                None => Ok(write(&|| true)),
            };
        };
        let Some(clock) = self.signing_clock.get() else {
            return refused(NotRenewed::ClockStopped);
        };
        let since = [signed.new.at];
        self.signing_moment(clock, signed.newest_inception, &since, |last, now| {
            if !signed.new.times.hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(NotMade::Times));
            }
            let marks = match &rests_on {
                Some(rests) => rests
                    .hold(&self.renewal_marks.old_seen, &now.wait)
                    .or_else(waits)?,
                None => None,
            };
            let is_good =
                || (rests_on.as_ref()).is_none_or(|rests| rests.is_good(clock, marks.as_ref()));
            let written = write(&is_good);
            // The write is the point of the decision, also where it gives an error with no known end.
            // The proof after such an error only syncs and reads what this write left. So a mark that
            // comes from here on is of a look after the decision.
            drop(marks);
            Ok(written)
        })
    }

    /// Whether the store has the decision of `work`.
    fn keys_decided(&self, work: &KeyWork, now: UnixSeconds) -> Result<bool, Waits> {
        self.are_keys_decided(&work.command, &work.apex, now)
    }

    /// Whether the store has the decision of `command`, a change of the keys of `apex`, after a write
    /// that makes each earlier one durable.
    fn are_keys_decided(
        &self,
        command: &CommandId,
        apex: &[u8],
        now: UnixSeconds,
    ) -> Result<bool, Waits> {
        let active = self.generations.current()?;
        let apexes = [apex.to_vec()];
        self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
        Ok(self.decision_of(command)?.is_some())
    }

    /// Drop the change of `work`, which has no decision, for `why`: its files, and then its row.
    /// What does not go stays with the zone, and a later try goes on.
    ///
    /// Whether all of it went.
    fn drop_keys(&self, id: &ZoneId, work: &KeyWork, why: String, now: UnixSeconds) -> bool {
        let dropped = self.try_drop_keys(id, work, &why, now);
        let is_gone = dropped.is_ok();
        let open = match dropped {
            Ok(()) => None,
            Err(Waits(problem)) => {
                tracing::error!(
                    command = work.command.as_str(),
                    zone = id.as_str(),
                    why,
                    problem,
                    "a change of keys that was not decided left a file or its row, and its zone \
                     takes no other change until they went"
                );
                work.at(Stage::Dropping(why))
            }
        };
        self.owe(id, open);
        is_gone
    }

    /// Delete the prepared key file of `command`, which the last run recorded and never decided, and
    /// say whether the row of the command can end. A row of another change has no such file.
    ///
    /// The row alone names the file. So the file goes for certain before the row does, or a loss of
    /// power brings back a file that nothing names. Beside a held name such a file stays for good, and
    /// it stops each later change of the keys.
    pub(in crate::command) fn undecided_keys_went(
        &self,
        command: &CommandId,
        now: UnixSeconds,
    ) -> bool {
        let row = match self.control.get(command) {
            Ok(row) => row.as_ref().and_then(KeysRow::of),
            Err(error) => {
                tracing::error!(%command, %error, "the row of a command waits for the next start");
                return false;
            }
        };
        let Some((id, row)) = row.and_then(|row| Some((ZoneId::new(&row.zone).ok()?, row))) else {
            return true;
        };
        let end = self.drop_undecided_file(command, &id, &row, now);
        if let Err(Waits(problem)) = &end {
            tracing::error!(
                %command,
                zone = id.as_str(),
                problem,
                "a change of keys that was not decided can have left its prepared key file, so its \
                 row waits for the next start"
            );
        }
        end.is_ok()
    }

    /// Finish `command`, which the last run staged. Where it does not run, the key file that it
    /// prepared goes first, because the row of the command alone names it.
    pub(in crate::command) fn finish_with_keys(
        &self,
        command: &state::Recorded,
        now: UnixSeconds,
    ) -> Result<Finished, CommandError> {
        let finished = self.finish(command);
        match finished {
            // The caller writes an undecided one off, with its versions and its key file.
            Ok(Finished::Activated | Finished::Undecided) => finished,
            _ if self.undecided_keys_went(&command.id, now) => finished,
            _ => Ok(Finished::Waits),
        }
    }

    pub(super) fn drop_undecided_file(
        &self,
        command: &CommandId,
        id: &ZoneId,
        row: &KeysRow,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let Some(apex) = dns_proto::Name::from_text(row.apex.as_str()) else {
            return Err(Waits(String::from("the row has no name that reads")));
        };
        if self.are_keys_decided(command, &apex_key(&apex), now)? {
            return Err(Waits(String::from("the serial witness has its decision")));
        }
        let Some(facts) = self.witness_lock().as_ref().map(|held| held.protected()) else {
            return Err(Waits(String::from("the serial witness is not open")));
        };
        // Both can pass, and the row is what names the file then.
        if !facts.knows_each_name() || facts.is_changing(&apex) {
            return Err(Waits(String::from(
                "the facts of the signing are lost, or another change of its name did not end",
            )));
        }
        if let Some(open) = &self.key_files {
            let files = open()?;
            let end =
                next_keys::drop_undecided(&*files, &facts, id, KeyFileId::from_octets(row.key))?;
            if end != NextFile::Gone {
                next_keys::say(id, Ok(end));
            }
        }
        Ok(())
    }

    fn try_drop_keys(
        &self,
        id: &ZoneId,
        work: &KeyWork,
        why: &str,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        self.versions_of(&work.command, Some(vec![id.clone()]), None)
            .and_then(|found| self.drop_prepared(found, Some(&work.command), now))?;
        let facts = self.witness_lock().as_ref().map(|held| held.protected());
        if let (Some(facts), Some(open)) = (facts, &self.key_files) {
            let files = open()?;
            // Also where no file is there: a delete with no sync can come back.
            let end = next_keys::drop_next(&*files, &facts, id, Some(work.files))?;
            if end != NextFile::Gone {
                next_keys::say(id, Ok(end));
            }
        }
        self.control
            .set_state(&work.command, CommandState::Failed, Some(why), now)?;
        self.end_answer_of(&work.command, now)
    }

    /// Take the open change of the keys of `id` as far as it goes. Each stage that ended is kept, so
    /// a later try goes on from there.
    pub(super) fn settle_keys(&self, id: &ZoneId) -> Result<(), End> {
        let now = UnixSeconds::new(self.wall_now());
        loop {
            let Some(Open::Keys(work)) = self.unsettled().of(id) else {
                return Ok(());
            };
            let next = match &work.stage {
                Stage::Deciding(why) => match self.keys_decided(&work, now)? {
                    true => Stage::Walking,
                    false => Stage::Dropping(format!("the change was not decided: {why}")),
                },
                Stage::Walking => match self.with_room(id, &work)? {
                    Some(open) => {
                        self.owe(id, Some(open));
                        continue;
                    }
                    None => {
                        self.walk_keys(&work.command, work.grounds, now)?;
                        Stage::Publishing
                    }
                },
                Stage::Publishing if !work.has_moved && self.has_moved(&work.command, now)? => {
                    self.owe(id, KeyWork::clone(&work).moved().at(Stage::Publishing));
                    continue;
                }
                // A start can have stopped the zone, and the change failed. The clients then get the
                // version of before, which the row still names.
                Stage::Publishing
                    if !work.has_moved && !(work.signs && self.is_stopped_for_files(id)) =>
                {
                    Stage::Result(FileOwed::Nothing)
                }
                Stage::Publishing | Stage::Serving => {
                    self.publish_keys(id, &work, now)?;
                    continue;
                }
                Stage::Result(file) => return self.end_keys(id, &work, file, now),
                Stage::Dropping(why) => {
                    self.try_drop_keys(id, &work, why, now)?;
                    self.owe(id, None);
                    return Ok(());
                }
            };
            self.owe(id, work.at(next));
        }
    }

    /// The decision of `command` with its proven end.
    fn ended_keys(
        &self,
        command: &CommandId,
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<SigningDecision>, Waits> {
        let Some(decision) = self.decision_of(command)? else {
            return Ok(None);
        };
        match self.proven(&decision, active, now)? {
            Some(decision) if is_settled(&decision) => Ok(Some(decision)),
            _ => Err(Waits(String::from("its end is not proven"))),
        }
    }

    /// Whether the row of the change `command` moved to its version. Its end is proven first.
    pub(super) fn has_moved(&self, command: &CommandId, now: UnixSeconds) -> Result<bool, Waits> {
        let active = self.generations.current()?;
        let decision = self.ended_keys(command, active, now)?;
        Ok(decision.is_some_and(|decision| {
            let mut targets = decision.targets.iter();
            targets.any(|stored| {
                stored.state == TargetState::Done
                    && matches!(stored.target.row, TargetRow::Signed(_))
            })
        }))
    }

    /// Give the file of `version`, which serves, the name of the committed one, and say what it still
    /// needs.
    fn name_file(&self, version: Arc<Zone>, file: Arc<NamedFile>) -> FileOwed {
        let synced = self.generations.sync_pointer().map_err(End::from);
        match synced.and_then(|()| self.rename_next(&version, &file)) {
            Ok(Filed::Named | Filed::Lost) => FileOwed::Nothing,
            Ok(Filed::Waits) | Err(_) => FileOwed::Rename(version, file),
        }
    }

    /// Do the last steps of `work`: the name of its file, its row and its cleanup. Each one ends on
    /// its own.
    fn end_keys(
        &self,
        id: &ZoneId,
        work: &KeyWork,
        file: &FileOwed,
        now: UnixSeconds,
    ) -> Result<(), End> {
        let told = self.finish_keys(&work.command, now);
        let file = match file {
            FileOwed::Rename(version, file) => {
                self.name_file(Arc::clone(version), Arc::clone(file))
            }
            file => file.clone(),
        };
        if let Err(problem) = told {
            self.owe(id, work.at(Stage::Result(file)));
            return Err(problem.into());
        }
        let (open, ended) = match file {
            FileOwed::Nothing => (None, Ok(())),
            FileOwed::Rename(_, file) => (
                Some(Open::Rename(file)),
                waits("the file of the version that serves waits for its name"),
            ),
        };
        self.owe(id, open);
        ended
    }

    /// Say in the ledger how the change of keys `command` ended, delete what it left, and then forget
    /// its decision. It runs at a start too, and it can run twice.
    pub(super) fn finish_keys(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let active = self.generations.current()?;
        let Some(decision) = self.ended_keys(command, active, now)? else {
            // An earlier try forgot it, as its last step.
            return Ok(());
        };
        let end = decision.head.end.as_ref();
        let (state, problem) = match end.map(|end| end.result) {
            None | Some(DecisionResult::Applied) => (CommandState::Activated, None),
            Some(DecisionResult::Failed) => (
                CommandState::Failed,
                end.and_then(|end| end.problem.clone()),
            ),
            Some(DecisionResult::Void) => (
                CommandState::Failed,
                Some(String::from("a restore ended the change")),
            ),
        };
        if state == CommandState::Failed {
            // The files go for certain before the ledger says that nothing is left of the change.
            for stored in &decision.targets {
                let Ok(id) = ZoneId::new(stored.target.zone_or_empty()) else {
                    continue;
                };
                let own = end::discard_own(&self.roots.state.path, &id, command)?;
                if let Prepared::Stays(why) = own {
                    tracing::warn!(zone = %id, why, "a prepared signed version stays");
                }
            }
            self.drop_next_keys(&decision)?;
        }
        let row = self.control.get(command)?;
        if row.is_some_and(|row| row.state == CommandState::Received) {
            self.control
                .set_state(command, state, problem.as_deref(), now)?;
            tracing::info!(
                command = command.as_str(),
                state = state.label(),
                "the ledger has the end of a change of keys"
            );
        }
        self.end_answer_of(command, now)?;
        if state != CommandState::Failed {
            self.drop_next_keys(&decision)?;
            self.renewal_marks.key_file_changed();
        }
        self.name_ended_keys(&decision)?;
        self.on_store(active, |store, basis| store.forget_decision(command, basis))?;
        Ok(())
    }
}

fn fault_of(fault: KeyFileFault) -> End {
    End::Refused(NotRenewed::Keys(fault))
}

fn serial_of(new: &NewVersion) -> u32 {
    new.id.serial.value()
}

/// The one target of a change that puts `file` in the place of the file of `before`.
fn target_of(
    before: &Before,
    (file, step): (&KeyFile, Option<TargetRollover>),
    signed: Option<&Signed>,
    digest: Option<ContentDigest>,
) -> SigningTarget {
    let zone = &before.zone;
    let row = before.row.as_ref();
    let (moves, fact) = match signed {
        Some(signed) => (
            TargetRow::Signed(signed.new.serve(None, None).row),
            SignedFact::Set,
        ),
        None => (TargetRow::Stays, SignedFact::Keep),
    };
    SigningTarget {
        apex: apex_key(zone.apex()),
        zone_id: Some(String::from(zone.id().as_str())),
        base: row.map(|row| BaseRow {
            serial: row.serial,
            digest: row.digest,
            digest_version: row.digest_version,
        }),
        row: moves,
        fact,
        ends_hold: None,
        source: digest.map(|digest| digest.octets()),
        key_before: before.from.map(|from| *from.octets()),
        key_after: Some(*file.identity().octets()),
        frames: None,
        permission: None,
        end: None,
        key_note: None,
        rollover: step,
        retired_name: before
            .retired
            .as_ref()
            .map(|name| String::from(name.as_str())),
    }
}

/// Refuses the new file `file` where it takes a private key away: no retired name keeps the file in
/// place, `current`, and `file` has not each key of it.
fn takes_no_key(
    (id, current): (&ZoneId, Option<&KeyFile>),
    retired: Option<&RetiredName>,
    file: &KeyFile,
) -> Result<(), End> {
    match current {
        Some(current) if retired.is_none() && !file.has_each_key_of(current) => {
            refused(keeps_file(id, None))
        }
        _ => Ok(()),
    }
}

/// The refusal of a change that does not say to keep the key file in place, which does not read where
/// `fault` is there.
fn keeps_file(id: &ZoneId, fault: Option<KeyFileFault>) -> NotRenewed {
    let why = match fault {
        Some(fault) => format!("does not read ({fault})"),
        None => String::from("has a private key that the new key file has not"),
    };
    NotRenewed::File(format!(
        "{}/{id}/keys.toml {why}, and it can be the only copy of a key. Ask for the change with the \
         retirement of this file, which keeps it under another name",
        super::lost::KEYS_DIR,
    ))
}

/// What the history says of a change that gives the zone `id` the key file `file`. It names a new key by
/// its role and its tag.
fn summary_of(id: &ZoneId, file: &KeyFile) -> String {
    let is_new = |key: &&StoredKey| key.state() == RolloverState::Incoming;
    let Some(new) = file.keys().iter().find(is_new) else {
        return format!("{SUMMARY} {id}");
    };
    let (role, tag) = (role_word(new.key().role()), new.key().dnskey().key_tag());
    format!("{SUMMARY} {id}: the {role} changes, and the new key has the tag {tag}")
}

/// The row of the change that gives `zone` the key file `file`, where the file `retired` leaves. `None`
/// where a DS record can name no key of it. It names the new key of a rollover, and else that key.
fn row_of(
    (kind, what): (KeysKind, &str),
    (zone, retired): (&Zone, Option<&RetiredName>),
    file: &KeyFile,
    done: &KeysChanged,
) -> Option<KeysRow> {
    let first = file.keys().iter().find(|key| key.can_have_a_ds())?;
    let is_new = |key: &&StoredKey| key.state() == RolloverState::Incoming;
    let key = file.keys().iter().find(is_new).unwrap_or(first).key();
    Some(KeysRow {
        kind,
        zone: String::from(zone.id().as_str()),
        what: String::from(what),
        apex: ApexText::of(&apex_key(zone.apex()))?,
        key: *done.key.octets(),
        serial: done.serial,
        tag: key.dnskey().key_tag(),
        algorithm: key.algorithm().algorithm().value(),
        retired: retired.map(|name| String::from(name.as_str())),
    })
}
