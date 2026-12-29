//! What a person says about a rollover that runs: where it goes, or what no look can prove of its step.
//! The words are an audited override, and they change no key.
//!
//! The row of the audit comes first. Then one write of the serial witness keeps the words, and it leaves
//! a receipt. The row gets its end by that receipt, also at the next start after a cut.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use dns_proto::{Name, Serial};
use signer::{KeyFileId, RolloverError};
use state::{
    GoalChoice, NewOverride, OverrideWay, SaidFact, SaidStep, SerialWitness, SigningBasis,
    SigningRollover, StoreError,
};
use tadoru_core::rights::Authority;
use tadoru_core::{CommandId, SigningLooks, UnixSeconds};
use zone::{Zone, ZoneId};

use super::shown::{goal_of_now, mark_of};
use super::{NotRolled, rolls_named_key};
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::signing::looks_report::LooksReport;
use crate::command::signing::preview::OverrideError;
use crate::command::signing::renew::{shared, wrote_nothing};
use crate::command::touched::in_time;
use crate::command::witness::{apex_key, utc_text};
use crate::command::{By, CommandError, ConfigManager, KeyFileFault, Locked};

/// What a person says about the step of a rollover that the person saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SayRollover {
    pub zone: ZoneId,
    /// The mark of that step, from [`SignedZone::step_mark`].
    pub seen: String,
    pub word: RolloverWord,
}

/// What a statement rests on by the newest report of the looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rests {
    /// What that look came from.
    pub sources: SourcesSeen,
    /// Whether a look of this step has the server of the statement among those for which a person can speak.
    /// Without it the audit has the statement and no wait ever counts it. The answer is the same in both cases,
    /// so it tells nobody which server is asked. A statement about the parent does not use it.
    pub counts: bool,
}

/// How to ask what a statement rests on. The caller has the rule, because this crate does not know what an
/// account can see. The config manager asks it with its lock held and the report held still, so no other answer
/// of a server comes between that judgment and the write.
#[derive(Clone, Copy)]
pub struct RestsNow<'a> {
    pub report: &'a LooksReport,
    /// `None` where nobody can state this now.
    pub judge: &'a dyn Fn(&SigningLooks) -> Option<Rests>,
}

/// What the list of the servers of a look came from. The names are those of the look, and the mark is the one
/// that the person sends back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcesSeen {
    /// [`SignedZone::sources_mark`](crate::SignedZone::sources_mark) of the look.
    pub mark: [u8; 32],
    /// The names that the look asked for.
    pub named: Vec<Name<'static>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverWord {
    /// The new key replaces the old one. Where this is the choice already, it changes nothing without
    /// `again`. With it, each wait of the step starts again and what was stated about the step goes.
    Finish { again: bool },
    /// The old key stays, and the new one goes. `again` is as for [`Self::Finish`].
    Cancel { again: bool },
    /// The server at this address serves the version of the step, although it gives no answer.
    ServerIsCurrent { at: SocketAddr },
    /// The parent names the key that stays and no other one, although one of its servers gives no answer.
    ParentNamesStayingKeyAlone {
        /// The person also looked at the name servers that the parent names, and each of them has both
        /// keys. Only then the statement counts for the servers of the zone. It is what the person said, and
        /// never what the last look asks for.
        names_servers: bool,
    },
}

/// The answer to a choice that is made already. The audit has no row of it.
const CHOSEN_ALREADY: &str = "This goal is chosen already, so nothing changed.";

/// How many words about the rollovers of one zone one account can say in [`A_DAY`]. A word that changes
/// nothing counts too, because the audit keeps a row of each one and no prune takes it. Two are never refused
/// for it: a word on the socket, and a change of the goal to a cancel, which ends a danger. A cancel that is
/// chosen already and starts its waits again ends none, so it has the bound.
const MOST_WORDS: NonZeroU32 = NonZeroU32::new(200).unwrap();

/// The seconds of a day.
const A_DAY: u32 = 24 * 60 * 60;

/// Why nothing was said about a rollover.
#[derive(Debug, thiserror::Error)]
pub enum SayRefused {
    #[error("signing a zone is not open in this build")]
    NotOpen,
    #[error("no rollover runs in the zone {0}")]
    NoRollover(ZoneId),
    #[error(
        "the new ZSK of the zone {0} signs already, so its rollover goes on to its end. A new one can \
         start after that"
    )]
    TooLate(ZoneId),
    #[error("the rollover of the zone {0} is one of a ZSK, so it waits for nothing of the parent")]
    NotOfTheParent(ZoneId),
    #[error(
        "no version of the zone {0} has the new keys yet, so nothing can be stated about this step"
    )]
    NoVersion(ZoneId),
    #[error(
        "nobody chose yet which key of the zone {0} stays. Choose that first, because the choice takes \
         away what was stated before it"
    )]
    NoGoal(ZoneId),
    #[error(
        "the address of the server {0} is of one link alone, and a statement does not keep the link. Give \
         the server another address"
    )]
    OfOneLink(SocketAddr),
    #[error("the port of a server is not 0")]
    NoPort,
    #[error("the zone {0} is held, or it is not served signed")]
    NotFree(ZoneId),
    #[error(
        "you made {MOST_WORDS} choices and statements about the key changes of the zone {zone} in the last \
         24 hours, and the audit keeps each one. The next one is possible from {} on. The command `tadoru \
         zone signing rollover` on the host of the server has no such limit",
        utc_text(next.value())
    )]
    TooMany { zone: ZoneId, next: UnixSeconds },
    #[error("the key file of the zone {zone} does not read: {fault}")]
    NotRead { zone: ZoneId, fault: KeyFileFault },
    /// The rollover moved on, or somebody chose again, since the person looked.
    #[error("the rollover of the zone {0} is at another step now. Look at it again")]
    LookAgain(ZoneId),
    /// A name server, its address or a NOTIFY target is another one than at the look that the person saw.
    /// Each address gets this answer, also one that no look asks.
    #[error(
        "the servers of the zone {0} can be other ones now than at the look that you saw, or the server \
         started again since. Read the zone again, look at the servers that it shows, and then send the \
         statement again"
    )]
    OtherServers(ZoneId),
    /// The row of the audit has an answer of its own, or it cannot have one yet.
    #[error(transparent)]
    Override(#[from] OverrideError),
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl RolloverWord {
    const fn way(self) -> OverrideWay {
        match self {
            Self::Finish { .. } => OverrideWay::Finish,
            Self::Cancel { .. } => OverrideWay::CancelRollover,
            Self::ServerIsCurrent { .. } => OverrideWay::StateServer,
            Self::ParentNamesStayingKeyAlone { .. } => OverrideWay::StateParent,
        }
    }

    /// The same word with its address as a look has it.
    fn canonical(self) -> Self {
        match self {
            Self::ServerIsCurrent { at } => Self::ServerIsCurrent {
                at: SocketAddr::new(at.ip().to_canonical(), at.port()),
            },
            word => word,
        }
    }

    /// The word and the step as the audit keeps them. They tell two questions with one id apart. Whether
    /// a statement counts is no part of it, and nobody hears it.
    fn said_at(self, seen: &str) -> String {
        let (word, more) = match self {
            Self::Finish { again } => (
                String::from("finish the rollover with the new key"),
                again.then_some("start each wait again"),
            ),
            Self::Cancel { again } => (
                String::from("cancel the rollover and keep the old key"),
                again.then_some("start each wait again"),
            ),
            Self::ServerIsCurrent { at } => (
                format!("the server {at} serves the version of the step"),
                None,
            ),
            Self::ParentNamesStayingKeyAlone { names_servers } => (
                String::from("the parent names the key that stays and no other one"),
                names_servers.then_some("each server that it names for the zone has both keys"),
            ),
        };
        let more = more.map_or_else(String::new, |more| format!(", and {more}"));
        format!("{word}{more}{AT_THE_STEP}{seen}")
    }

    /// Whether it speaks of the parent. Only the change of a key that the parent names takes such a word.
    const fn is_of_parent(self) -> bool {
        matches!(self, Self::ParentNamesStayingKeyAlone { .. })
    }

    /// The goal that the word chooses, with whether it starts the waits of the same goal again.
    const fn chooses(self) -> Option<(GoalChoice, bool)> {
        match self {
            Self::Finish { again } => Some((GoalChoice::Finish, again)),
            Self::Cancel { again } => Some((GoalChoice::Cancel, again)),
            Self::ServerIsCurrent { .. } | Self::ParentNamesStayingKeyAlone { .. } => None,
        }
    }

    /// `counts` is of a statement about a server ([`Rests::counts`]).
    fn write(
        self,
        counts: bool,
        step: &SaidStep<'_>,
        store: &SerialWitness,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let done = match self {
            Self::Finish { .. } => store.choose_goal(step, GoalChoice::Finish, basis, now),
            Self::Cancel { .. } => store.choose_goal(step, GoalChoice::Cancel, basis, now),
            Self::ServerIsCurrent { .. } if !counts => {
                return store.state_nothing(step, basis, now);
            }
            Self::ServerIsCurrent { at } => {
                match store.state_fact(step, SaidFact::Server(at), basis, now) {
                    // A refusal would say that a look asks this server, so the answer is the one of each other
                    // address.
                    Err(StoreError::SigningFull { limit, .. }) => {
                        store.state_nothing(step, basis, now)?;
                        tracing::warn!(
                            limit,
                            "a statement of a person about a server of a signed zone counts for nothing, \
                             because the store has no room for one more"
                        );
                        return Ok(());
                    }
                    done => done,
                }
            }
            Self::ParentNamesStayingKeyAlone { names_servers } => {
                store.state_fact(step, SaidFact::Parent { names_servers }, basis, now)
            }
        };
        done.map(drop)
    }
}

/// What comes before the mark of the step in the words of a row.
const AT_THE_STEP: &str = ", at the step ";

/// The words of a row with no mark of its step, for a sentence that a person reads.
pub(in crate::command::signing) fn stated_in(said: &str) -> &str {
    said.rsplit_once(AT_THE_STEP).map_or(said, |(word, _)| word)
}

/// Whether `at` is an address of one link alone. A statement has no place for the number of the link, so
/// it would name no server that a look asks.
fn is_of_one_link(at: SocketAddr) -> bool {
    matches!(at, SocketAddr::V6(at) if at.scope_id() != 0 || at.ip().is_unicast_link_local())
}

/// What tells one step of a rollover from another: the key file, the serial of the version that brought
/// it, and the goal.
pub(super) struct Step {
    pub(super) file: KeyFileId,
    pub(super) brought: Option<Serial>,
    pub(super) goal: Option<SigningRollover>,
}

impl Step {
    pub(super) fn goal_number(&self) -> u64 {
        self.goal.as_ref().map_or(0, |goal| goal.goal)
    }

    /// 32 hex digits that name the step of the zone at `apex`.
    pub(super) fn mark(&self, apex: &[u8]) -> String {
        let serial = self.brought.map(|serial| serial.value().to_be_bytes());
        let serial = serial.as_ref().map_or(&[][..], |serial| &serial[..]);
        let goal = self.goal_number().to_be_bytes();
        mark_of(&[apex, self.file.octets(), serial, &goal])
    }

    /// What the person saw, for the audit. `tags` are the tags of the keys in the file.
    fn shown(&self, tags: &[u16]) -> String {
        let version = self.brought.map_or_else(
            || String::from("no version yet"),
            |serial| format!("the version {}", serial.value()),
        );
        let goal = match self.goal.as_ref().map(|goal| goal.choice) {
            Some(GoalChoice::Finish) => "the goal to finish",
            Some(GoalChoice::Cancel) => "the goal to cancel",
            None => "no goal",
        };
        let tags: Vec<_> = tags.iter().map(u16::to_string).collect();
        let keys = tags.join(", ");
        format!("the keys {keys}, {version}, {goal}")
    }
}

impl SigningHandle<'_> {
    /// Keep what `actor` says about the rollover of a zone, as command `id`. It changes no key: the next
    /// looks judge by it. A choice of another goal starts the waits again and takes away what was stated
    /// before. It gives the answer that the audit keeps, and a repeat of the command gets the same one. A
    /// choice that is made already changes nothing and has no row.
    ///
    /// It needs a person with the right to change the zone, and an admin where the parent names the key
    /// that rolls. A statement needs `rests`, and it is refused where that says no.
    ///
    /// # Errors
    ///
    /// [`SayRefused`]. Nothing is kept then, but for [`OverrideError::NotSettled`]: a repeat of the
    /// command says what became of it.
    pub fn say_of_rollover(
        self,
        id: &CommandId,
        (actor, by): (&str, &By),
        ask: &SayRollover,
        rests: Option<RestsNow<'_>>,
    ) -> Result<String, SayRefused> {
        if !settings::zones::signing_is_open() {
            return Err(SayRefused::NotOpen);
        }
        let applying = (self.manager.hold_for(Purpose::Command)).map_err(CommandError::from)?;
        applying
            .locked()
            .say_of_rollover(id, (actor, by), ask, rests)
    }

    /// The answer that the audit keeps of the command `id`, where `ask` is a repeat of it, else `None`. It takes
    /// no lock and reads no look and no key, so a repeat waits for none of them. A word that is new, or whose row
    /// has no end yet, goes to [`Self::say_of_rollover`], which asks each point again.
    ///
    /// # Errors
    ///
    /// [`SayRefused`], as that call gives it for the same row.
    pub fn answer_about_rollover(
        self,
        id: &CommandId,
        (actor, by): (&str, &By),
        ask: &SayRollover,
    ) -> Result<Option<String>, SayRefused> {
        if !settings::zones::signing_is_open() {
            return Err(SayRefused::NotOpen);
        }
        in_time(&by.1)?;
        self.manager.ask_zone(by, &ask.zone)?;
        self.manager.ask_role(by, ask.word.is_of_parent())?;
        match self.manager.kept_answer(id, actor, ask) {
            Ok((_, answer)) => Ok(answer),
            Err(SayRefused::Override(OverrideError::NotSettled(_))) => Ok(None),
            Err(refused) => Err(refused),
        }
    }
}

impl ConfigManager {
    /// The zone of `ask`, and the answer of its command where the ledger has one of the same question. The caller
    /// asks for the rights before.
    fn kept_answer(
        &self,
        id: &CommandId,
        actor: &str,
        ask: &SayRollover,
    ) -> Result<(Arc<Zone>, Option<String>), SayRefused> {
        let word = ask.word.canonical();
        let published = self.live.as_ref().map(|live| live.snapshot());
        let at = (published.as_ref()).and_then(|published| shared(published, &ask.zone));
        let at = at.ok_or_else(|| SayRefused::NotFree(ask.zone.clone()))?;
        let row = self.control.signing_override(id);
        let row = row.map_err(|error| OverrideError::Unknown(error.to_string()))?;
        if row.is_some_and(|row| row.said != word.said_at(&ask.seen)) {
            return Err(OverrideError::OtherCommand(id.clone()).into());
        }
        let answer = self.answer_to((id, actor, at.apex(), word.way()))?;
        Ok((Arc::clone(at), answer))
    }
}

impl Locked<'_> {
    fn say_of_rollover(
        &self,
        id: &CommandId,
        (actor, by): (&str, &By),
        ask: &SayRollover,
        rests: Option<RestsNow<'_>>,
    ) -> Result<String, SayRefused> {
        let (zone, word) = (&ask.zone, ask.word.canonical());
        in_time(&by.1)?;
        // Only a rollover of the key that the parent names takes a statement about the parent. So its
        // stored answer is for an admin too.
        self.ask_person(by, zone, word.is_of_parent())?;
        if let RolloverWord::ServerIsCurrent { at } = ask.word
            && is_of_one_link(at)
        {
            return Err(SayRefused::OfOneLink(at));
        }
        let (at, answer) = self.kept_answer(id, actor, ask)?;
        if let Some(answer) = answer {
            return Ok(answer);
        }
        let apex = apex_key(at.apex());
        let said = word.said_at(&ask.seen);
        let asked = (id, actor, at.apex(), word.way());

        if let Some(command) = self.owner().bar() {
            return Err(CommandError::NotSettled { command }.into());
        }
        self.settle_zone(zone)?;
        let facts = self.witness_lock().as_ref().map(|held| held.protected());
        let is_settled = facts.is_some_and(|facts| {
            facts.knows_each_name() && facts.is_settled(at.apex()) && !facts.is_changing(at.apex())
        });
        if !is_settled || self.unsettled().of(zone).is_some() {
            return Err(SayRefused::NotFree(zone.clone()));
        }
        let (step, chosen, tags) = self.step_of(&at, by, word)?;
        if step.mark(&apex) != ask.seen {
            return Err(SayRefused::LookAgain(zone.clone()));
        }
        if let Some((choice, false)) = word.chooses()
            && chosen == Some(choice)
        {
            return Ok(String::from(CHOSEN_ALREADY));
        }

        // It lives until the write is done, so no look says something else before that.
        let held = rests.filter(|_| word.chooses().is_none());
        let held = held.map(|rests| (rests.judge, rests.report.hold()));
        let mut counts = false;
        if word.chooses().is_none() {
            let signing = self.zones().signing();
            let is_same = |seen: &SourcesSeen| {
                signing.sources_mark(zone, &seen.named).as_ref() == Some(&seen.mark)
            };
            let rests = held.as_ref().and_then(|(judge, looks)| judge(looks));
            let Some(rests) = rests.filter(|rests| is_same(&rests.sources)) else {
                return Err(SayRefused::OtherServers(zone.clone()));
            };
            counts = rests.counts;
        }

        let now = UnixSeconds::new(self.wall_now());
        let shown = step.shown(&tags);
        let row = NewOverride {
            audit: rand::random(),
            command: id,
            apex: &apex,
            asked: word.way(),
            actor,
            by: &by.2,
            shown: &shown,
            said: &said,
        };
        let active = self.generations.current().map_err(CommandError::from)?;
        // The goal is another one here, or the person asks for the waits again.
        let ends_a_danger =
            matches!(word, RolloverWord::Cancel { .. }) && chosen != Some(GoalChoice::Cancel);
        if by.1 == Authority::Socket || ends_a_danger {
            self.record_release(&row, now)?;
        } else {
            let recorded = self.control.record_bounded(&row, now, (MOST_WORDS, A_DAY));
            if let Some(next) = self.recorded(&row, recorded, now)? {
                let zone = zone.clone();
                return Err(SayRefused::TooMany { zone, next });
            }
        }
        let step = SaidStep {
            command: id,
            audit: row.audit,
            apex: &apex,
            zone_id: zone.as_str(),
            key_identity: *step.file.octets(),
            serial: step.brought,
            goal: step.goal_number(),
        };
        let written = self.on_store(active, |store, basis| {
            word.write(counts, &step, store, basis, now)
        });
        drop(held);
        match written {
            Err(error)
                if wrote_nothing(&error) || matches!(error, StoreError::SigningRefused { .. }) =>
            {
                return Err(self.fails(&row, error.to_string(), now).into());
            }
            Err(error) => tracing::error!(
                command = id.as_str(),
                error = &error as &(dyn std::error::Error + 'static),
                "it is not known whether the store has the word of a person about a rollover, so its \
                 receipt says it after a proof"
            ),
            Ok(_) => {}
        }
        self.end_by_receipt(id, now);
        let answer = self.answer_to(asked)?;
        Ok(answer.ok_or_else(|| OverrideError::NotSettled(format!("the override {id}")))?)
    }

    /// The step of the rollover of `zone` with its goal and the tags of its keys, where the caller can say
    /// `word` about it.
    fn step_of(
        &self,
        zone: &Zone,
        by: &By,
        word: RolloverWord,
    ) -> Result<(Step, Option<GoalChoice>, Vec<u16>), SayRefused> {
        let id = zone.id();
        let not_free = || SayRefused::NotFree(id.clone());
        let not_read = |fault| SayRefused::NotRead {
            zone: id.clone(),
            fault,
        };
        let files = self.key_files.as_ref().ok_or_else(not_free)?;
        let files = files().map_err(not_read)?;
        let file = files.read(id, zone.apex()).map_err(not_read)?;
        let file = file.ok_or_else(not_free)?;
        let is_of_parent = rolls_named_key(&file);
        self.ask_person(by, id, is_of_parent)?;
        let is_goal = word.chooses().is_some();
        match signer::can_choose_goal(&file) {
            Err(RolloverError::NoRollover) => return Err(SayRefused::NoRollover(id.clone())),
            Err(RolloverError::TooLate) if is_goal => return Err(SayRefused::TooLate(id.clone())),
            Ok(()) | Err(RolloverError::TooLate) => {}
            Err(_) => return Err(not_free()),
        }
        match word {
            RolloverWord::ParentNamesStayingKeyAlone { .. } if !is_of_parent => {
                return Err(SayRefused::NotOfTheParent(id.clone()));
            }
            RolloverWord::ServerIsCurrent { at } if at.port() == 0 => {
                return Err(SayRefused::NoPort);
            }
            _ => {}
        }
        let rows = self.signed_rows(zone).map_err(|error| match error {
            NotRolled::Keys(error) => SayRefused::Command(error),
            _ => not_free(),
        })?;
        if rows.served.key != Some(*file.identity().octets()) {
            return Err(not_free());
        }
        let brought = rows.served.brought.map(|brought| brought.serial);
        if !is_goal && is_of_parent && rows.goal.is_none() {
            return Err(SayRefused::NoGoal(id.clone()));
        }
        if !is_goal && brought.is_none() {
            return Err(SayRefused::NoVersion(id.clone()));
        }
        let chosen = goal_of_now(&file, rows.goal.as_ref());
        let step = Step {
            file: file.identity(),
            brought,
            goal: rows.goal,
        };
        let keys = file.keys().iter();
        let tags = keys.map(|key| key.key().dnskey().key_tag()).collect();
        Ok((step, chosen, tags))
    }
}
