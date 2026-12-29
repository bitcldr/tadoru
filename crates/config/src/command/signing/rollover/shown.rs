//! Where the rollover of a zone stands, by its key file and the rows of now. No look is in it: what a
//! look showed can be older than the last word of a person.

use dns_proto::{Name, Serial};
use sha2::Digest as _;
use signer::{KeyFile, KeyRole, RolloverState};
use state::{GoalChoice, SaidFact, SigningFact, SigningRollover, SigningRows};
use tadoru_core::UnixSeconds;

use super::said::Step;
use crate::command::ids::field;
use crate::command::signing::looks::SignedZone;
use crate::command::signing::show::{SigningShown, role_word};
use crate::command::witness::apex_key;

/// The rollover of a zone whose key file holds two keys of one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverShown {
    /// The mark of the step, which [`SayRollover::seen`](crate::SayRollover::seen) sends back. `None`
    /// where the store does not read: nothing says the goal then, and nobody can say a word.
    pub seen: Option<String>,
    /// The role of the key that changes.
    pub role: KeyRole,
    pub stage: StageShown,
    /// Where it goes. `None` for the key that the parent names says that a person has to choose.
    pub goal: Option<GoalChoice>,
    /// When a person chose the goal, `None` where nobody did.
    pub goal_since: Option<UnixSeconds>,
    /// A version of the zone has the keys of the step. Before that no wait begins.
    pub has_version: bool,
    /// What a person stated for this step, and when.
    pub stated: Vec<(SaidFact, UnixSeconds)>,
    /// The zone is frozen, so no step comes before a thaw, and only the wait of the old key counts.
    pub is_frozen: bool,
    /// Whether a person can choose now that the new key stays.
    pub can_finish: bool,
    /// Whether a person can choose now that the old key stays.
    pub can_cancel: bool,
}

impl RolloverShown {
    pub const fn role_word(&self) -> &'static str {
        role_word(self.role)
    }
}

/// How far a rollover is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageShown {
    /// The new ZSK is in the DNSKEY set and signs nothing.
    Published,
    /// The new ZSK signs, and the old one is still in the set.
    Replaced,
    /// Both keys that a parent can name sign.
    Doubled,
}

impl StageShown {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Replaced => "replaced",
            Self::Doubled => "doubled",
        }
    }
}

/// 32 hex digits for `parts`. Each part has its length before it, so no two lists of parts give the
/// digest the same octets.
pub(super) fn mark_of(parts: &[&[u8]]) -> String {
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        field(part, &mut hasher);
    }
    let digits = hasher.finalize();
    let digits = digits.iter().take(16);
    digits.map(|octet| format!("{octet:02x}")).collect()
}

/// The mark of the key file `identity` of the zone at `apex`. The identity is one of each octet of the
/// file, with its revision, which no later file of the zone has again. So the mark is another one after
/// a rollover that was canceled, although the keys are those of before.
pub(in crate::command::signing) fn key_file_mark(apex: &[u8], identity: &[u8; 32]) -> String {
    mark_of(&[b"key file", apex, identity])
}

/// Where the rollover with the key file `file` goes. The one of a ZSK waits for no person, so it goes on
/// where nobody chose, and nothing else is left once the new key signs.
pub(super) fn goal_of_now(file: &KeyFile, chosen: Option<&SigningRollover>) -> Option<GoalChoice> {
    match rolling(file)? {
        (KeyRole::Zsk, StageShown::Replaced) => Some(GoalChoice::Finish),
        (KeyRole::Zsk, _) => Some(chosen.map_or(GoalChoice::Finish, |goal| goal.choice)),
        _ => chosen.map(|goal| goal.choice),
    }
}

/// The role that changes in `file`, and how far that is. `None` where no rollover runs.
fn rolling(file: &KeyFile) -> Option<(KeyRole, StageShown)> {
    let mut keys = file.keys().iter();
    let moved = keys.find(|key| key.state() != RolloverState::Active)?;
    let role = moved.key().role();
    let stage = match (role, moved.state()) {
        (KeyRole::Zsk, RolloverState::Outgoing) => StageShown::Replaced,
        (KeyRole::Zsk, _) => StageShown::Published,
        _ => StageShown::Doubled,
    };
    Some((role, stage))
}

/// The rollover of the zone at `apex`, where its key file `file` is in one. `rows` is what the store
/// says, `serves` is whether the zone serves signed answers with no hold, and `is_frozen` whether it is frozen.
pub(in crate::command::signing) fn rollover_shown(
    file: Option<&KeyFile>,
    apex: &Name<'_>,
    rows: Option<&SigningRows>,
    (serves, is_frozen): (bool, bool),
) -> Option<RolloverShown> {
    let file = file?;
    let (role, stage) = rolling(file)?;
    let apex = apex_key(apex);
    let served = rows.and_then(|rows| rows.served_signed.iter().find(|row| row.apex == apex));
    let goal = rows.and_then(|rows| rows.rollovers.iter().find(|row| row.apex == apex));
    let step = Step {
        file: file.identity(),
        brought: served.and_then(|row| Some(row.brought?.serial)),
        goal: goal.cloned(),
    };
    let is_of_file = served.is_some_and(|row| row.key == Some(*file.identity().octets()));
    let is_of_step = |fact: &&SigningFact| {
        fact.apex == apex
            && fact.key_identity == *step.file.octets()
            && step.brought.map(Serial::value) == Some(fact.serial)
            && fact.goal == step.goal_number()
    };
    let stated = rows.iter().flat_map(|rows| &rows.facts).filter(is_of_step);
    let stated = stated.map(|row| (row.fact, row.at)).collect();
    let can_choose = serves && is_of_file && signer::can_choose_goal(file).is_ok();
    Some(RolloverShown {
        seen: rows.map(|_| step.mark(&apex)),
        role,
        stage,
        goal: rows.and_then(|_| goal_of_now(file, goal)),
        goal_since: goal.map(|goal| goal.since),
        has_version: is_of_file && step.brought.is_some(),
        stated,
        is_frozen,
        can_finish: can_choose,
        can_cancel: can_choose,
    })
}

impl SigningShown {
    /// The mark of the key file that is in place. The start of a rollover sends it back, so a request
    /// that comes again starts no second one. `None` where no file is there, or where it does not read.
    pub fn key_file_mark(&self) -> Option<String> {
        let identity = self.key_file.as_ref()?;
        Some(key_file_mark(&apex_key(&self.apex), identity))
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
