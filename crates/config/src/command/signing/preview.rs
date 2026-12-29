//! What stands at the apex of a signed zone, and which ways a person has to end its hold or its
//! signing with no proof of the parent zone. It only reads.

use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use dns_proto::Name;
use signer::{KeyFile, KeyFileId};
use state::{
    AuditState, EndsMark, HoldWord, OpenEnds, OverrideRow, OverrideWay, ServedKey, SigningHold,
    WitnessRow,
};
use tadoru_core::{CommandId, Revision, UnixSeconds};
use zone::sign::SignatureTimes;
use zone::{Zone, ZoneId};

use super::ask::{Ask, AskId, Asks};
use super::guard::Kind;
use super::lost::KEYS_DIR;
use super::renew::{End, shared};
use super::show::{KeyFaultKind, SigningStop};
use super::source_at::{FileMark, Found, NamedZone, Records};
use super::version::{NotMade, algorithm_of, keys_fit, reusable};
use super::word_bound::says_too_many_ends;
use crate::PrintedCommand;
use crate::command::applying::{Applying, Locked, Purpose};
use crate::command::handles::SigningHandle;
use crate::command::journal::updates::Head;
use crate::command::witness::system_time;
use crate::command::witness::{AtApex, apex_key, stops_in};
use crate::command::{ConfigManager, Held, KeyFileFault, KeyFileLook};

/// The most octets of each text that the audit of an override keeps.
const MOST_TEXT: usize = 4096;

/// What a person sees before an override of one name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub apex: Name<'static>,
    /// Each way of an override, open or closed.
    pub ways: Vec<(OverrideWay, OfferedWay)>,
    /// What stands now, one fact in each line.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferedWay {
    /// The person can take it with `ask`, which holds for this way alone. `words` say the risk.
    Open {
        ask: AskId,
        words: String,
    },
    Closed {
        reason: String,
    },
}

/// Why there is no preview, or why an answer to one is not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OverrideError {
    #[error("the server is stopping")]
    Stopping,
    #[error("{apex} is not held and was not served signed, so there is nothing to end")]
    NothingToEnd { apex: Name<'static> },
    #[error("the last change of a signed zone is not at its end: {0}")]
    NotSettled(String),
    #[error(
        "the facts of the signing are lost. Restart the server first, because its start says which \
         names are held"
    )]
    Lost,
    #[error("the key files are not open")]
    NoKeyFiles,
    /// A read failed before the first write.
    #[error("nothing says what stands at the name now: {0}")]
    Unknown(String),
    /// The ledger did not read, so the command can stand and nothing says it.
    #[error("nothing says if this was carried out: {0}")]
    OutcomeUnread(String),
    /// The id is unknown, too old, used or of another call, or something moved since.
    #[error("this is not what stands now. Ask for the preview again")]
    Changed,
    /// It was refused before its first write, so no row says it.
    #[error("nothing was changed: {0}")]
    Refused(String),
    /// The store did not take its row, and nothing is done without one.
    #[error("nothing was changed, because the audit did not take it: {0}")]
    NotRecorded(String),
    /// The account is at its bound. No row says this refusal.
    #[error("{}", says_too_many_ends(apex, *next, "override"))]
    TooMany {
        apex: Name<'static>,
        next: UnixSeconds,
    },
    /// Its row says that it was not carried out.
    #[error("the override {command} was not carried out: {problem}")]
    Failed { command: CommandId, problem: String },
    /// Its row came with a restore, and nothing of the archive says how it ended. That does not change.
    #[error(
        "a restore ended the override {0}, and it is not known if it was carried out. Ask for the \
         preview again, because it says what stands now"
    )]
    NotKnown(CommandId),
    #[error("the command {0} is one of another change. Send this with an id of its own")]
    OtherCommand(CommandId),
}

/// The key file at the place of a zone: which one it is, none, or why nothing says it. A file whose
/// content gives no key is one too.
pub(super) type KeySeen = Option<Result<KeyFileId, KeyFileFault>>;

/// What the applier can see of one apex without a read of its records. Where it is the same before and
/// after such a read, the records are the ones of it too. A person's answer is taken where it is the
/// same again.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Noted {
    pub(super) revision: Revision,
    /// The zone that the configuration has at the apex.
    zone: Option<ZoneId>,
    /// Whether that zone asks for a signature.
    is_signed: bool,
    /// Whether this process knows the zone as frozen, which a journal that does not read now leaves
    /// as it was.
    is_frozen: bool,
    /// The directory of the key file. For a zone that asks for a signature it is its own one. For another
    /// name it is the one that [`Locked::zone_with_files`] proves, whose files go with the signing.
    pub(super) keys_of: Option<ZoneId>,
    /// The stops of the zone that serves.
    stops: Option<String>,
    head: Option<Head>,
    /// The directories and the files that the reads go to, which a hand can change under the same
    /// head and the same row.
    pub(super) files: Option<[Option<FileMark>; 5]>,
    pub(super) row: Option<WitnessRow>,
    pub(super) hold: Option<SigningHold>,
    pub(super) served: Option<ServedKey>,
    pub(super) key: KeySeen,
    /// Why that key file gives no key.
    key_fault: Option<KeyFileFault>,
    /// Why nothing signs with that key file again, where a signing ended with it.
    ended_key: Option<String>,
    ends: Option<EndsMark>,
}

/// What stands at one apex.
pub(super) struct Stands {
    pub(super) apex: Name<'static>,
    pub(super) noted: Noted,
    /// The stop that the row gives, with its way out.
    row_stop: Option<String>,
    pub(super) named: Option<NamedZone>,
    pub(super) key: Option<KeyFile>,
    ends: Option<OpenEnds>,
    pub(super) records: Records,
    /// The records for the act, which costs a digest.
    found: Found,
    /// Whether the server runs, so that it can make a new version.
    runs: bool,
    /// The times of the signatures of a version that serves as it is, looked up with the server
    /// stopped alone.
    pub(super) times: Option<SignatureTimes>,
}

const WAYS: [OverrideWay; 3] = [OverrideWay::Serve, OverrideWay::Leave, OverrideWay::Delete];

/// What a person reads above the DS records of the key file.
const UNSEEN: &str = "This server did not see the DS records of the parent zone. Compare them with \
                      the ones of this key file:";

/// How often the records are read again where something moved during the read.
const TRIES: usize = 3;

impl SigningHandle<'_> {
    /// What stands at `apex`, and each way of an override with its words, for `actor`. The server
    /// keeps what each open way showed for 30 minutes.
    ///
    /// The lock of the applier is not held while the records are read, so no save and no update waits
    /// for it.
    ///
    /// # Errors
    ///
    /// [`OverrideError`], where no way can be judged. Nothing is written.
    pub fn preview_override(&self, actor: &str, apex: &Name<'_>) -> Result<Preview, OverrideError> {
        self.with_stands(apex, |stands, locked| {
            stands.preview(actor, locked.override_asks())
        })
    }

    /// Call `then` with what stands at `apex`, its records read, under the lock of the applier.
    ///
    /// # Errors
    ///
    /// [`OverrideError`], where no way can be judged. Nothing is written.
    pub(super) fn with_stands<T>(
        &self,
        apex: &Name<'_>,
        then: impl FnOnce(Stands, &Locked<'_>) -> T,
    ) -> Result<T, OverrideError> {
        let manager = self.manager;
        let apex = apex.clone().into_owned();
        for _ in 0..TRIES {
            let revision = manager.running_revision()?;
            // A read can fail because something moved, so the second look comes before its error.
            let (named, mut failed) = match manager.named_at(&apex, revision) {
                Ok(named) => (named, None),
                Err(reason) => (None, Some(reason)),
            };
            // With no answer of the configuration, no other directory is looked for.
            let is_signed = failed.is_some() || asks_for_a_signature(named.as_ref());
            let id = named.as_ref().map(|(id, _)| id);
            let at = (id, is_signed);
            hooks::looks();
            let locked = self.hold_to_read()?;
            let before = locked.locked().note(revision, &apex, at, None)?;
            drop(locked);
            let Some(before) = before else {
                continue;
            };
            let records = named.as_ref().map_or(Records::Off, |named| {
                let records = manager.records_of(named, revision);
                hooks::records_read();
                records
            });
            if let Records::NotRead(reason) = &records {
                failed = Some(reason.clone());
            }
            let mut stands = Stands {
                found: records.found(),
                records,
                named,
                ..before
            };
            if !stands.runs {
                match manager.served_times(&stands) {
                    Ok(times) => stands.times = times,
                    Err(reason) => failed = Some(reason),
                }
            }
            hooks::looks();
            let applying = self.hold_to_read()?;
            let at = (stands.id(), is_signed);
            let source = stands.records.zone();
            let again = applying.locked().note(revision, &apex, at, source)?;
            let Some(again) = again.filter(|again| again.noted == stands.noted) else {
                continue;
            };
            if let Some(reason) = failed {
                return Err(OverrideError::Unknown(reason));
            }
            stands.row_stop = again.row_stop;
            let now = system_time(manager.wall_now());
            stands.times = stands.times.filter(|times| times.hold_at(now));
            return Ok(then(stands, &applying.locked()));
        }
        Err(OverrideError::NotSettled(format!(
            "{apex} changed each time that its records were read"
        )))
    }

    fn hold_to_read(&self) -> Result<Applying<'_>, OverrideError> {
        let held = self.manager.hold_for(Purpose::Read);
        held.map_err(|_| OverrideError::Stopping)
    }
}

impl ConfigManager {
    fn running_revision(&self) -> Result<Revision, OverrideError> {
        let current = self.generations.current();
        let current = current.map_err(|error| OverrideError::Unknown(error.to_string()))?;
        current.ok_or_else(|| {
            OverrideError::Unknown(String::from("this state root has no configuration yet"))
        })
    }

    /// The times of the version that the zone can serve with no new one, or why a read of it failed.
    pub(super) fn served_times(&self, stands: &Stands) -> Result<Option<SignatureTimes>, String> {
        let (Records::Read { zone, .. }, Some(keys)) = (&stands.records, &stands.key) else {
            return Ok(None);
        };
        let Some(policy) = zone.overrides().signing() else {
            return Ok(None);
        };
        let (root, row) = (&self.roots.state.path, stands.noted.row.as_ref());
        let now = system_time(self.wall_now());
        let found = reusable(root, zone, row, (keys, policy), now);
        let found = found.map_err(|error| error.to_string())?;
        Ok(found.map(|found| found.times))
    }
}

impl Locked<'_> {
    /// What stands at `apex`, where the configuration has the zone `id`, or none, and says if it asks for a
    /// signature. The records are not read. With no server, `source` is the zone that the words of a stop
    /// of the row are for.
    ///
    /// The zone comes from the revision `of`, and it gives `None` where another one runs. A search for the
    /// key file with the zone of an older one can fail on a directory that is of no concern.
    fn note(
        &self,
        of: Revision,
        apex: &Name<'static>,
        (id, is_signed): (Option<&ZoneId>, bool),
        source: Option<&Zone>,
    ) -> Result<Option<Stands>, OverrideError> {
        if let Some(command) = self.owner().bar() {
            return Err(OverrideError::NotSettled(format!("the command {command}")));
        }
        let unknown = |error: &dyn std::fmt::Display| OverrideError::Unknown(error.to_string());
        let revision = self.running_revision()?;
        let published = self.live.as_ref().map(|live| live.snapshot());
        if published.is_some_and(|published| published.revision != revision) {
            return Err(OverrideError::NotSettled(String::from(
                "another revision serves than the one that the pointer names",
            )));
        }
        let served_zone = self.served_zone(id);
        let AtApex {
            protected,
            row,
            stop: row_stop,
        } = self
            .witness_at(apex, served_zone.as_deref().or(source))
            .map_err(OverrideError::Unknown)?;
        if !protected.knows_each_name() {
            return Err(OverrideError::Lost);
        }
        // An end clears the hold and the mark before its row gets its end, so the row comes first.
        let key = apex_key(apex);
        let received = self.control.received_overrides();
        let received = received.map_err(|error| unknown(&error))?;
        if let Some(open) = received.iter().find(|row| row.apex == key) {
            return Err(OverrideError::NotSettled(format!(
                "the override {} of {apex} has no end yet. A running server ends it by itself, so ask \
                 again in a moment. If the server is stopped, start it",
                open.command
            )));
        }
        let (hold, served) = (protected.hold(apex), protected.served(apex));
        if hold.is_none() && protected.is_held(apex) {
            // The end of a hold compares its row, and no row stands here.
            return Err(OverrideError::Refused(format!(
                "{apex} is held, and the last start could not write that. Correct the cause that its \
                 log names, then start the server again"
            )));
        }
        if hold.is_none() && served == ServedKey::NotServed {
            // A key file can be on its way to such a zone, and the command of it is the next to ask for.
            if let Some(command) = id.and_then(|id| self.unsettled().keys_of(id)) {
                return Err(OverrideError::NotSettled(format!("the command {command}")));
            }
            return Err(OverrideError::NothingToEnd { apex: apex.clone() });
        }
        let of_row = row.as_ref().and_then(zone_of);
        let owes = |id: Option<&ZoneId>| id.is_some_and(|id| self.unsettled().of(id).is_some());
        let not_settled = || OverrideError::NotSettled(format!("a step of {apex}"));
        if owes(id.or(of_row.as_ref())) || protected.is_changing(apex) {
            return Err(not_settled());
        }
        if revision != of {
            return Ok(None);
        }
        let keys_of = match is_signed {
            true => id.cloned().or(of_row),
            false => self.zone_with_files(apex, (of_row, id.cloned()))?,
        };
        if owes(keys_of.as_ref()) {
            return Err(not_settled());
        }
        let ends = self.control.open_ends(&key);
        let ends = ends.map_err(|error| unknown(&error))?;
        let open = self.key_files.as_ref().ok_or(OverrideError::NoKeyFiles)?;
        let look = keys_of
            .as_ref()
            .map(|id| open().and_then(|files| files.look(id, apex)));
        let (key, mark, key_fault) = match look {
            None | Some(Ok(None)) => (None, None, None),
            Some(Ok(Some(KeyFileLook { identity, keys, .. }))) => match keys {
                Ok(keys) => (Some(keys), Some(Ok(identity)), None),
                // An override can end the signing with this file, so its identity counts.
                Err(error) => (None, Some(Ok(identity)), Some(error.into())),
            },
            Some(Err(fault)) => (None, Some(Err(fault)), Some(fault)),
        };
        let ended_key = match (&keys_of, &key) {
            (Some(id), Some(keys)) => {
                self.ended_key((id, apex), keys.identity(), hold.is_some())?
            }
            _ => None,
        };
        let stops = served_zone.and_then(|zone| zone.explicit_stop().map(str::to_owned));
        Ok(Some(Stands {
            apex: apex.clone(),
            noted: Noted {
                revision,
                zone: id.cloned(),
                is_signed,
                is_frozen: self.live.is_some()
                    && id.is_some_and(|id| matches!(self.files_held(id), Held::Frozen(_))),
                keys_of,
                stops,
                head: id.and_then(|id| self.head(id)),
                files: id.map(|id| self.marks_of(id)),
                row,
                hold,
                served: Some(served),
                key: mark,
                key_fault,
                ended_key,
                ends: ends.as_ref().map(|ends| ends.mark),
            },
            row_stop,
            named: None,
            key,
            ends,
            records: Records::Off,
            found: Found::Nothing,
            runs: self.live.is_some(),
            times: None,
        }))
    }

    /// Why nothing signs with the key file `key` of the zone `id` again, with each way on for a name that
    /// `is_held` or not, or `None` where it can sign.
    fn ended_key(
        &self,
        (id, apex): (&ZoneId, &Name<'_>),
        key: KeyFileId,
        is_held: bool,
    ) -> Result<Option<String>, OverrideError> {
        match self.refuse_ended_key((id, apex), key) {
            Ok(()) => Ok(None),
            Err(End::Waits(why)) => Err(OverrideError::Unknown(why)),
            // Only a held name takes a new key in the place of a key file that it did not sign with.
            Err(End::Refused(why)) if !is_held => Ok(Some(why.to_string())),
            Err(End::Refused(why)) => Ok(Some(format!(
                "{why}. With the server running, `tadoru zone signing on {id} --new-key` does both: \
                 it retires that file and gives the zone a new key in the hold"
            ))),
        }
    }

    /// The zone `id` of the published set, also where it is turned off.
    fn served_zone(&self, id: Option<&ZoneId>) -> Option<Arc<Zone>> {
        let published = self.live.as_ref()?.snapshot();
        id.and_then(|id| shared(&published, id)).cloned()
    }

    /// Use the answer `ask` of `actor` up. Nothing says yet that what the person saw still stands.
    ///
    /// # Errors
    ///
    /// [`OverrideError::Changed`] for an id that is not of this call.
    pub(super) fn take_kept(
        &self,
        actor: &str,
        apex: &Name<'_>,
        way: OverrideWay,
        ask: &AskId,
    ) -> Result<Ask, OverrideError> {
        let taken = self.override_asks().take(ask, Instant::now());
        let taken = taken.ok_or(OverrideError::Changed)?;
        if taken.actor != actor || taken.apex != apex_key(apex) || taken.way != way {
            return Err(OverrideError::Changed);
        }
        Ok(taken)
    }

    /// What stands at `apex` now, where it is what the person of `taken` saw. An act that takes more
    /// than one turn asks it in each one. The records are not read.
    ///
    /// # Errors
    ///
    /// [`OverrideError::Changed`] where something moved, and the others where nothing can be judged now.
    pub(super) fn stands_again(
        &self,
        apex: &Name<'static>,
        taken: &Ask,
    ) -> Result<Stands, OverrideError> {
        let at = (taken.noted.zone.as_ref(), taken.noted.is_signed);
        let noted = self.note(taken.noted.revision, apex, at, None);
        let now = system_time(self.wall_now());
        if taken.times.is_some_and(|times| !times.hold_at(now)) {
            return Err(OverrideError::Changed);
        }
        match noted {
            Ok(Some(stands)) if stands.noted == taken.noted => Ok(stands),
            Ok(_) | Err(OverrideError::NothingToEnd { .. }) => Err(OverrideError::Changed),
            Err(error) => Err(error),
        }
    }
}

/// The first stop in `stops` that is neither the hold of the zone nor its wait for a signed form.
pub(super) fn other_stop(stops: &str) -> Option<&str> {
    stops_in(stops).find(|stop| {
        !matches!(
            SigningStop::of(stop),
            SigningStop::Held | SigningStop::SignedBefore
        )
    })
}

/// The zone that `row` names.
pub(super) fn zone_of(row: &WitnessRow) -> Option<ZoneId> {
    ZoneId::new(row.zone_id.as_deref()?).ok()
}

/// Whether the zone `named` is one that this server signs.
fn asks_for_a_signature(named: Option<&NamedZone>) -> bool {
    named.is_some_and(|(_, zone)| zone.kind == Kind::Primary && zone.policy.is_some())
}

impl Stands {
    fn id(&self) -> Option<&ZoneId> {
        self.named.as_ref().map(|(id, _)| id)
    }

    /// Whether the zone that was read is the one that the look at the name gave, or both gave none.
    pub(super) fn names_the_noted_zone(&self) -> bool {
        self.id() == self.noted.zone.as_ref() && self.is_signed() == self.noted.is_signed
    }

    /// Whether a zone that asks for a signature is there.
    pub(super) fn is_signed(&self) -> bool {
        asks_for_a_signature(self.named.as_ref())
    }

    /// Whether the way `leave` is open for a name with no signed zone, where the zone at the name is still
    /// the one of [`Noted`].
    pub(super) fn leaves_unsigned(&self) -> Result<(), OverrideError> {
        if !self.names_the_noted_zone() {
            return Err(OverrideError::Changed);
        }
        if self.is_signed() {
            return Err(OverrideError::Refused(format!(
                "a zone that asks for a signature is at {}, so its signing ends with a change of the \
                 zone alone",
                self.apex
            )));
        }
        self.judge(OverrideWay::Leave)
            .map(drop)
            .map_err(OverrideError::Refused)
    }

    /// The preview for `actor`, where `asks` keeps what each open way shows.
    fn preview(self, actor: &str, asks: &Asks) -> Preview {
        let lines = self.lines();
        let now = Instant::now();
        let ways = WAYS.map(|way| {
            let shown = match self.judge(way) {
                Ok(words) => OfferedWay::Open {
                    ask: asks.keep(self.ask(actor, way, &words, &lines), now),
                    words,
                },
                Err(reason) => OfferedWay::Closed { reason },
            };
            (way, shown)
        });
        Preview {
            apex: self.apex,
            ways: ways.into(),
            lines,
        }
    }

    /// The words of the risk of `way`, or why it is closed.
    pub(super) fn judge(&self, way: OverrideWay) -> Result<String, String> {
        if let Records::InDoubt(reason) = &self.records {
            return Err(format!("nothing sure says what the records are: {reason}"));
        }
        match way {
            OverrideWay::Serve => self.serve(),
            OverrideWay::Leave => self.leave(),
            OverrideWay::Delete => self.delete(),
            OverrideWay::Resume => Err(String::from("a resume ends nothing")),
            OverrideWay::Finish
            | OverrideWay::CancelRollover
            | OverrideWay::StateServer
            | OverrideWay::StateParent
            | OverrideWay::StateList => Err(String::from("a word on a rollover ends nothing")),
        }
    }

    fn serve(&self) -> Result<String, String> {
        let name = self.apex.to_string();
        if !self.is_signed() {
            return Err(format!(
                "no zone that asks for a signature is at {name}. Give the zone its table [signing] \
                 again in zone.toml, or run `{}`",
                PrintedCommand::Leave { apex: &name }
            ));
        }
        let zone = match &self.records {
            Records::Read { zone, .. } => zone,
            Records::Damaged(reason) => {
                self.freeze_ends(reason)?;
                return Err(format!(
                    "the records of the zone do not read: {reason}. Correct that, or delete the zone \
                     with `--delete-zone`"
                ));
            }
            _ => {
                return Err(String::from(
                    "the zone is turned off. Turn it on, and ask again",
                ));
            }
        };
        self.serves()?;
        let keys = self.keys()?;
        if let Some(reason) = &self.noted.ended_key {
            return Err(reason.clone());
        }
        let Some(policy) = zone.overrides().signing() else {
            return Err(String::from("the zone asks for no signature"));
        };
        match keys_fit(keys, policy) {
            Ok(()) => {}
            Err(NotMade::OtherMode) => {
                let (has, asks) = match policy.split_keys() {
                    true => ("one key", "two"),
                    false => ("two keys", "one"),
                };
                // The server makes no RSA key, and an import brings one key.
                let is_rsa = policy.algorithm() == zone::PolicyAlgorithm::RsaSha256;
                let way = match (is_rsa, policy.split_keys()) {
                    (true, true) => {
                        "Put split_keys back, and take zsk_days out too where the table has it"
                    }
                    (true, false) => "Put split_keys back, or import a key",
                    (false, true) => "Make new keys first",
                    (false, false) => "Import a key file that fits or make a new one first",
                };
                return Err(format!(
                    "the key file {} has {has}, and the zone asks for {asks}, by split_keys of \
                     [signing]. {way}, or use `--leave`",
                    self.key_place()
                ));
            }
            Err(_) => {
                return Err(format!(
                    "the key file {} has keys of the algorithm {}, and the zone asks for {}. Correct \
                     one of the two",
                    self.key_place(),
                    keys.algorithm().algorithm(),
                    algorithm_of(policy.algorithm()).algorithm()
                ));
            }
        }
        let is_last = self.signed_with(keys.identity());
        if self.noted.hold.is_none() && is_last {
            return Err(String::from(
                "nothing is held, and the zone is signed with this key file",
            ));
        }
        zone::sign::takes_signature(zone, policy.denial()).map_err(|error| error.to_string())?;
        if !self.runs && self.times.is_none() {
            return Err(String::from(
                "the zone needs new signatures, and only a running server makes them. Start the \
                 server, and ask again",
            ));
        }
        let hold = self.noted.hold.as_ref();
        let words = match hold.is_some_and(|hold| hold.word == HoldWord::Archive) {
            _ if is_last => LAST_KEY.to_owned(),
            true => format!("{OTHER_KEY} {FROM_ARCHIVE}"),
            false => OTHER_KEY.to_owned(),
        };
        let ended = if self.ends.is_some() { ENDED } else { "" };
        Ok(format!("{words}{ended} {CACHES}"))
    }

    fn leave(&self) -> Result<String, String> {
        match &self.records {
            Records::Damaged(reason) if self.is_signed() => {
                self.freeze_ends(reason)?;
                return Err(format!(
                    "the records of the zone do not read, so no unsigned zone can answer in its \
                     place: {reason}. The way `--delete-zone` ends the signing with the zone"
                ));
            }
            // A zone that goes on to answer needs both.
            Records::Read {
                frozen: true, zone, ..
            } => {
                return Err(format!(
                    "the zone is frozen. Run `{}` first",
                    PrintedCommand::Thaw {
                        zone: zone.id(),
                        bump: false
                    }
                ));
            }
            _ => {}
        }
        if self.is_signed() {
            self.serves()?;
            if !self.runs {
                return Err(String::from(
                    "this way changes the zone and moves its serial, and only a running server does \
                     that. Start the server first, and ask again",
                ));
            }
        } else if let (Some(_), Some(stop)) = (&self.named, &self.row_stop) {
            // The end of the hold of an unsigned zone does not need the zone to serve.
            return Err(stop.clone());
        }
        Ok(format!("{LEAVES}{} {CACHES}", self.wider()))
    }

    fn delete(&self) -> Result<String, String> {
        let name = self.apex.to_string();
        let (Records::Damaged(reason), true, Some(id)) =
            (&self.records, self.is_signed(), self.id())
        else {
            return Err(format!(
                "this way is only for a signed zone whose records do not read. Run `{}`",
                PrintedCommand::Leave { apex: &name }
            ));
        };
        if !self.runs {
            return Err(String::from(
                "this way deletes the zone, and only a running server does that. Start the server \
                 first, and ask again",
            ));
        }
        self.freeze_ends(reason)?;
        Ok(format!(
            "The records of the zone do not read: {reason}. If a backup has the journal of the zone, \
             stop the server, restore the file from there first, and ask again. The next preview shows \
             if that journal has the changes that this server knows. This way deletes the zone {name} \
             from the configuration, with each record of its file. The server no longer uses the \
             changes in its journal. If the file of the journal is there, it stays in the state root. If \
             you make the zone again, give it another ID, because a zone with the ID {id} stops with \
             `freeze-uncertain`, also after a restart and also if the journal is lost. It is not known if the zone was frozen, so edits that a person \
             made in its files during a freeze are deleted too. The server then does not answer for it. The files in {}/{id}/ \
             go, so copy them first. {LEAVES} If another zone of this server is above the name, that \
             zone answers for it from then on. {CACHES}",
            crate::ZONES_DIR
        ))
    }

    /// Refuse each way of a zone that this process knows as frozen, whose records do not read for
    /// `reason`. No command here ends that freeze, and the act refuses the deletion for it.
    fn freeze_ends(&self, reason: &str) -> Result<(), String> {
        if !self.noted.is_frozen {
            return Ok(());
        }
        Err(format!(
            "the zone is frozen, and its journal does not read, so no thaw can end the freeze: \
             {reason}. Stop the server, put the journal back from a backup, and start the server \
             again. With no backup, start the server again, and ask again"
        ))
    }

    /// The sentence for a name with no zone of its own that is turned on.
    fn wider(&self) -> &'static str {
        match &self.named {
            Some((_, zone)) if zone.enabled => "",
            _ => {
                " If another zone of this server is above the name, that zone answers for it from \
                 then on."
            }
        }
    }

    /// Refuse a way that needs the zone to serve after it, where the row or another cause stops it.
    fn serves(&self) -> Result<(), String> {
        if let Some(stop) = &self.row_stop {
            return Err(stop.clone());
        }
        match self.noted.stops.as_deref().and_then(other_stop) {
            Some(stop) => Err(format!("another cause stops the zone: {stop}")),
            None => Ok(()),
        }
    }

    fn key_place(&self) -> String {
        match &self.noted.keys_of {
            Some(id) => format!("{KEYS_DIR}/{id}/keys.toml"),
            None => format!("{KEYS_DIR}/"),
        }
    }

    /// The key file that can sign, or why there is none.
    fn keys(&self) -> Result<&KeyFile, String> {
        let place = self.key_place();
        let fault = match (&self.key, self.noted.key_fault) {
            (Some(keys), _) => return Ok(keys),
            (None, Some(fault)) => fault,
            (None, _) => {
                return Err(format!(
                    "no key file is at {place}. Import a key or make a new one first, or use \
                     `--leave`"
                ));
            }
        };
        let step = match KeyFaultKind::of(fault) {
            KeyFaultKind::Damaged => "Import a key or make a new one first, or use `--leave`",
            KeyFaultKind::LaterForm | KeyFaultKind::OtherZone => {
                "Put back the file of this node, or start the build that wrote it"
            }
            KeyFaultKind::Refused | KeyFaultKind::Unreadable => {
                "Correct that, or put back the file of this node, and ask again"
            }
        };
        Err(format!(
            "the key file at {place} gives no key: {fault}. {step}"
        ))
    }

    fn signed_with(&self, key: KeyFileId) -> bool {
        self.noted.served == Some(ServedKey::Is(*key.octets()))
    }

    /// What stands, one fact in each line. No line has the identity of a key file, because an answer
    /// never shows one.
    fn lines(&self) -> Vec<String> {
        self.lines_with(UNSEEN)
    }

    /// [`Self::lines`], with `before_own` above the DS records of the key file.
    pub(super) fn lines_with(&self, before_own: &str) -> Vec<String> {
        let mut lines = vec![match &self.noted.hold {
            None => format!("{} is not held.", self.apex),
            Some(hold) => {
                let word = match hold.word {
                    HoldWord::Node => "the key file was the one of this node then",
                    HoldWord::Archive => "the key file came from a backup or was here then",
                    HoldWord::None => "no key file read then",
                };
                format!(
                    "{} is held since {}: {word}.",
                    self.apex,
                    moment(hold.since)
                )
            }
        }];
        lines.push(self.zone_line());
        lines.push(match &self.noted.row {
            Some(row) => format!("The last serial that the name served is {}.", row.serial),
            None => String::from("Nothing says which serial the name served last."),
        });
        let place = self.key_place();
        match (&self.key, self.noted.key_fault) {
            _ if self.noted.keys_of.is_none() => {
                lines.push(String::from("Nothing names the directory of the key file."));
            }
            (None, Some(fault)) => {
                lines.push(format!("The key file at {place} gives no key: {fault}."));
            }
            (None, _) => lines.push(format!("No key file is at {place}.")),
            (Some(keys), _) => {
                let last = match self.noted.served {
                    _ if self.signed_with(keys.identity()) => "This node signed with it last.",
                    Some(ServedKey::Is(_)) => "This node signed with another key file last.",
                    _ => "Nothing says that this node signed with it.",
                };
                lines.push(format!("The key file at {place} reads. {last}"));
                lines.push(String::from(before_own));
                let keys = keys.keys().iter().filter(|key| key.can_have_a_ds());
                lines.extend(keys.map(|key| match key.key().ds(&self.apex) {
                    Ok(ds) => format!("{} IN DS {ds}", self.apex),
                    Err(error) => format!("A key gives no DS record: {error}."),
                }));
            }
        }
        lines.extend(self.ends.iter().flat_map(|ends| &ends.rows).map(end_line));
        lines
    }

    fn zone_line(&self) -> String {
        let Some((id, zone)) = &self.named else {
            return String::from("No zone is at the name.");
        };
        let mut line = match (zone.kind, self.is_signed()) {
            (Kind::Primary, true) => format!("The zone {id} asks for a signature"),
            (Kind::Primary, false) => format!("The zone {id} asks for no signature"),
            (Kind::NeverSigned | Kind::NoRecords, _) => {
                format!("The zone {id} has a kind that this server never signs")
            }
        };
        if !zone.enabled {
            line.push_str(", is turned off");
        }
        match &self.records {
            Records::Read { frozen: true, .. } => line.push_str(", is frozen"),
            Records::InDoubt(why) => {
                line.push_str(&format!(
                    ", and nothing sure says what its records are: {why}"
                ));
            }
            Records::Damaged(why) => {
                line.push_str(&format!(", and its records do not read: {why}"));
            }
            _ => {}
        }
        line.push('.');
        if let Some(stop) = self.noted.stops.as_deref().and_then(other_stop) {
            line.push_str(&format!(" Another cause stops it: {stop}."));
        }
        if !self.runs {
            line.push_str(
                " The server is stopped, so its next start checks the zone against the other zones.",
            );
        }
        line
    }

    /// What the server keeps of `way` for `actor`.
    pub(super) fn ask(&self, actor: &str, way: OverrideWay, words: &str, lines: &[String]) -> Ask {
        Ask {
            actor: String::from(actor),
            apex: apex_key(&self.apex),
            way,
            noted: self.noted.clone(),
            found: self.found.clone(),
            times: self.times.filter(|_| way == OverrideWay::Serve),
            shown: cut(lines.join("\n")),
            said: cut(String::from(words)),
        }
    }
}

pub(super) fn moment(at: UnixSeconds) -> String {
    let since = Duration::from_secs(u64::try_from(at.value()).unwrap_or_default());
    file_io::moment::to_datetime(UNIX_EPOCH + since).to_string()
}

/// What an end of the signing that nobody cleared says.
fn end_line(end: &OverrideRow) -> String {
    let (at, way) = (moment(end.received_at), end.asked.word());
    match end.state {
        AuditState::Applied => format!(
            "A person ended the signing of this name with `{way}` at {at}. Nothing says that the old \
             DS records are gone."
        ),
        _ => format!(
            "A person asked for `{way}` at {at}, which may have ended the signing of this name. \
             Nothing says that the old DS records are gone."
        ),
    }
}

/// `text` with at most the octets that the audit takes.
pub(super) fn cut(mut text: String) -> String {
    text.truncate(text.floor_char_boundary(MOST_TEXT));
    text
}

/// What `--serve` risks with the key file that this node signed with last.
const LAST_KEY: &str = "This node signed with this key file last. It does not know if another server \
    signed the zone with other keys since. If the parent names only such other keys, validating \
    clients refuse the zone.";

/// What `--serve` risks with a key file that this node did not sign with last.
const OTHER_KEY: &str = "This node did not sign with this key file last. If the parent zone has DS \
    records and none of them fits a key of this file, validating clients refuse the zone. If the \
    parent has no DS record, they take it as an unsigned zone.";

/// What comes on top after a restore, whose word does not say which key file stands now.
const FROM_ARCHIVE: &str = "The key file can also be the one of the backup. If a key changed after \
    that backup, a resolver can refuse the zone while it keeps the later DNSKEY set or its \
    signatures. That can last as long as their TTL.";

/// What `--serve` risks besides, where an earlier end of the signing is open.
const ENDED: &str = " An earlier override ended the signing of this name, or may have ended it, and \
    nothing says that the DS records of that time are gone.";

/// What the end of the signing risks.
const LEAVES: &str = "Validating clients refuse the zone while the parent or a cache has a DS record \
    of it. A resolver where a person set a trust anchor for the zone refuses it until that anchor \
    goes.";

/// How long a DS record goes on to count.
const CACHES: &str = "A cache keeps a DS record for its TTL, which is not known here, and a resolver \
    that serves stale answers can keep it for some days more, often 3. While the parent has the old \
    DS record, each cache gets it again.";

#[cfg(test)]
pub(super) mod hooks;
/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
pub(super) mod hooks {
    use zone::ZoneId;
    use zone_store::journal::held::Unread;

    #[inline(always)]
    pub(in crate::command::signing) fn looks() {}

    #[inline(always)]
    pub(in crate::command::signing) fn records_read() {}

    #[inline(always)]
    pub(in crate::command::signing) fn proof_read(_id: &ZoneId) -> Result<(), Unread> {
        Ok(())
    }
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
