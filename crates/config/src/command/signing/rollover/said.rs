//! What a person says about a rollover that runs: where it goes, or what no look can prove of its step.
//! The words are an audited override, and they change no key.
//!
//! The row of the audit comes first. Then one write of the serial witness keeps the words, and it leaves
//! a receipt. The row gets its end by that receipt, also at the next start after a cut.

use std::net::SocketAddr;

use dns_proto::Serial;
use sha2::Digest as _;
use signer::{KeyFileId, RolloverError};
use state::{
    GoalChoice, NewOverride, OverrideWay, SaidFact, SaidStep, SerialWitness, SigningBasis,
    SigningRollover, StoreError,
};
use tadoru_core::{CommandId, UnixSeconds};
use zone::ZoneId;

use super::{NotRolled, rolls_named_key};
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::ids::field;
use crate::command::signing::looks::SignedZone;
use crate::command::signing::preview::OverrideError;
use crate::command::signing::renew::{shared, wrote_nothing};
use crate::command::touched::in_time;
use crate::command::witness::apex_key;
use crate::command::{By, CommandError, KeyFileFault, Locked};

/// What a person says about the step of a rollover that the person saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SayRollover {
    pub zone: ZoneId,
    /// The mark of that step, from [`SignedZone::step_mark`].
    pub seen: String,
    pub word: RolloverWord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverWord {
    /// The new key replaces the old one. A choice that was made before starts again with it.
    Finish,
    /// The old key stays, and the new one goes.
    Cancel,
    /// The server at this address serves the version of the step, although it gives no answer.
    ServerIsCurrent(SocketAddr),
    /// The parent names the key that stays and no other one, although one of its servers gives no answer.
    ParentNamesStayingKeyAlone,
}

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
    #[error("the key file of the zone {zone} does not read: {fault}")]
    NotRead { zone: ZoneId, fault: KeyFileFault },
    /// The rollover moved on, or somebody chose again, since the person looked.
    #[error("the rollover of the zone {0} is at another step now. Look at it again")]
    LookAgain(ZoneId),
    /// The row of the audit has an answer of its own, or it cannot have one yet.
    #[error(transparent)]
    Override(#[from] OverrideError),
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl RolloverWord {
    const fn way(self) -> OverrideWay {
        match self {
            Self::Finish => OverrideWay::Finish,
            Self::Cancel => OverrideWay::CancelRollover,
            Self::ServerIsCurrent(_) => OverrideWay::StateServer,
            Self::ParentNamesStayingKeyAlone => OverrideWay::StateParent,
        }
    }

    /// The same word with its address as a look has it.
    fn canonical(self) -> Self {
        match self {
            Self::ServerIsCurrent(at) => {
                Self::ServerIsCurrent(SocketAddr::new(at.ip().to_canonical(), at.port()))
            }
            word => word,
        }
    }

    /// The word and the step as the audit keeps them. They tell two questions with one id apart.
    fn said_at(self, seen: &str) -> String {
        let word = match self {
            Self::Finish => String::from("finish the rollover with the new key"),
            Self::Cancel => String::from("cancel the rollover and keep the old key"),
            Self::ServerIsCurrent(at) => format!("the server {at} serves the version of the step"),
            Self::ParentNamesStayingKeyAlone => {
                String::from("the parent names the key that stays and no other one")
            }
        };
        format!("{word}, at the step {seen}")
    }

    fn write(
        self,
        step: &SaidStep<'_>,
        store: &SerialWitness,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        let fact = match self {
            Self::Finish => return store.choose_goal(step, GoalChoice::Finish, basis, now),
            Self::Cancel => return store.choose_goal(step, GoalChoice::Cancel, basis, now),
            Self::ServerIsCurrent(at) => SaidFact::Server(at),
            Self::ParentNamesStayingKeyAlone => SaidFact::Parent,
        };
        store.state_fact(step, fact, basis, now)
    }
}

/// Whether `at` is an address of one link alone. A statement has no place for the number of the link, so
/// it would name no server that a look asks.
fn is_of_one_link(at: SocketAddr) -> bool {
    matches!(at, SocketAddr::V6(at) if at.scope_id() != 0 || at.ip().is_unicast_link_local())
}

/// What tells one step of a rollover from another: the key file, the serial of the version that brought
/// it, and the goal.
struct Step {
    file: KeyFileId,
    brought: Option<Serial>,
    goal: Option<SigningRollover>,
}

impl Step {
    fn goal_number(&self) -> u64 {
        self.goal.as_ref().map_or(0, |goal| goal.goal)
    }

    /// 32 hex digits that name the step of the zone at `apex`. Each part has its length before it, so no two
    /// steps give the digest the same octets.
    fn mark(&self, apex: &[u8]) -> String {
        let serial = self.brought.map(|serial| serial.value().to_be_bytes());
        let serial = serial.as_ref().map_or(&[][..], |serial| &serial[..]);
        let goal = self.goal_number().to_be_bytes();
        let mut hasher = sha2::Sha256::new();
        for part in [apex, self.file.octets(), serial, &goal] {
            field(part, &mut hasher);
        }
        let digits = hasher.finalize();
        let digits = digits.iter().take(16);
        digits.map(|octet| format!("{octet:02x}")).collect()
    }

    /// What the person saw, for the audit.
    fn shown(&self) -> String {
        let version = self.brought.map_or_else(
            || String::from("no version yet"),
            |serial| format!("the version {}", serial.value()),
        );
        let goal = match self.goal.as_ref().map(|goal| goal.choice) {
            Some(GoalChoice::Finish) => "the goal to finish",
            Some(GoalChoice::Cancel) => "the goal to cancel",
            None => "no goal",
        };
        format!("the key file {}, {version}, {goal}", self.file)
    }
}

impl SignedZone {
    /// The mark of the step that the zone is at. A person who saw this zone sends it back with what they
    /// say, so a word about an earlier step is refused.
    pub fn step_mark(&self) -> String {
        let step = Step {
            file: self.file.identity(),
            brought: self.brought,
            goal: self.goal.clone(),
        };
        step.mark(&self.witness_apex())
    }
}

impl SigningHandle<'_> {
    /// Keep what `actor` says about the rollover of a zone, as command `id`. It changes no key: the next
    /// looks judge by it. Each choice of a goal starts the waits again and takes away what was stated
    /// before. It gives the answer that the audit keeps, and a repeat of the command gets the same one.
    ///
    /// It needs a person with the right to change the zone, and an admin where the parent names the key
    /// that rolls.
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
    ) -> Result<String, SayRefused> {
        if !settings::zones::signing_is_open() {
            return Err(SayRefused::NotOpen);
        }
        let applying = (self.manager.hold_for(Purpose::Command)).map_err(CommandError::from)?;
        applying.locked().say_of_rollover(id, (actor, by), ask)
    }
}

impl Locked<'_> {
    fn say_of_rollover(
        &self,
        id: &CommandId,
        (actor, by): (&str, &By),
        ask: &SayRollover,
    ) -> Result<String, SayRefused> {
        let (zone, word) = (&ask.zone, ask.word.canonical());
        in_time(&by.1)?;
        self.ask_person(by, zone, false)?;
        if let RolloverWord::ServerIsCurrent(at) = ask.word
            && is_of_one_link(at)
        {
            return Err(SayRefused::OfOneLink(at));
        }
        let published = self.live.as_ref().map(|live| live.snapshot());
        let at = (published.as_ref()).and_then(|published| shared(published, zone));
        let at = at.ok_or_else(|| SayRefused::NotFree(zone.clone()))?;
        let apex = apex_key(at.apex());
        let said = word.said_at(&ask.seen);
        let asked = (id, actor, at.apex(), word.way());
        let row = self.control.signing_override(id);
        let row = row.map_err(CommandError::from)?;
        if row.is_some_and(|row| row.said != said) {
            return Err(OverrideError::OtherCommand(id.clone()).into());
        }
        if let Some(answer) = self.answer_to(asked)? {
            return Ok(answer);
        }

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
        let step = self.step_of(at, by, word)?;
        if step.mark(&apex) != ask.seen {
            return Err(SayRefused::LookAgain(zone.clone()));
        }

        let now = UnixSeconds::new(self.wall_now());
        let shown = step.shown();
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
        self.record_release(&row, now)?;
        let step = SaidStep {
            command: id,
            audit: row.audit,
            apex: &apex,
            zone_id: zone.as_str(),
            key_identity: *step.file.octets(),
            serial: step.brought,
            goal: step.goal_number(),
        };
        match self.on_store(active, |store, basis| word.write(&step, store, basis, now)) {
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

    /// The step of the rollover of `zone`, where the caller can say `word` about it.
    fn step_of(&self, zone: &zone::Zone, by: &By, word: RolloverWord) -> Result<Step, SayRefused> {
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
        let is_goal = matches!(word, RolloverWord::Finish | RolloverWord::Cancel);
        match signer::can_choose_goal(&file) {
            Err(RolloverError::NoRollover) => return Err(SayRefused::NoRollover(id.clone())),
            Err(RolloverError::TooLate) if is_goal => return Err(SayRefused::TooLate(id.clone())),
            Ok(()) | Err(RolloverError::TooLate) => {}
            Err(_) => return Err(not_free()),
        }
        match word {
            RolloverWord::ParentNamesStayingKeyAlone if !is_of_parent => {
                return Err(SayRefused::NotOfTheParent(id.clone()));
            }
            RolloverWord::ServerIsCurrent(at) if at.port() == 0 => return Err(SayRefused::NoPort),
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
        Ok(Step {
            file: file.identity(),
            brought,
            goal: rows.goal,
        })
    }
}
