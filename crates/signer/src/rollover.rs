//! The steps of a key rollover, and its cancel.
//!
//! [`judge_rollover`] takes the key file and what one look showed, and names the waits to run. The
//! caller runs them, and [`JudgedRollover::next`] says what comes then. Nothing here reads a clock,
//! a file or a network. The step stands in the key file alone, so nothing else has to agree with
//! it.
//!
//! A new ZSK comes into the DNSKEY set, then signs in the place of the old one, and then the old one
//! goes. A new KSK or CSK signs beside the old one until the parent names it alone.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Dnskey, Serial};

use crate::error::RolloverError;
use crate::evidence::{DsKeys, Finding, Lengths, Missing, Notice, ParentSeen, Word};
use crate::first_ds::{ZoneSeen, first_ds_key};
use crate::key::KeyRole;
use crate::key_file::{KeyFile, KeyFileId, RolloverState, StoredKey};

/// What a person wants of a rollover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverChoice {
    /// The new key stays.
    Finish,
    /// The old key stays.
    Cancel,
}

/// The choice that stands. Each new one has a larger number, so what was proved or stated for an
/// earlier one counts for nothing, also where a person comes back to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloverGoal {
    pub choice: RolloverChoice,
    pub number: u64,
}

/// Where a zone stands, as its key file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverStage {
    /// No rollover runs.
    Idle,
    /// The new ZSK is in the DNSKEY set and signs nothing.
    ZskPublished,
    /// The new ZSK signs, and the old one is still in the set.
    ZskReplaced,
    /// Both KSKs sign the DNSKEY set.
    KskDoubled,
    /// Both CSKs sign everything.
    CskDoubled,
}

/// What a wait or a stated fact is for. One with another value is for another step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepIdentity {
    pub file: KeyFileId,
    /// The serial of the version that brought the step.
    pub brought: Serial,
    pub goal: Option<RolloverGoal>,
}

/// A fact that a person stated, because no look can see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloverStatement {
    pub about: StepIdentity,
    pub fact: StatedFact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedFact {
    /// This server of the zone has the version of the step.
    ServerIsCurrent(SocketAddr),
    /// The parent names the key that stays, and it alone.
    ParentNamesStayingKeyAlone {
        /// Each server that the parent names for the zone has both keys too. Only then the statement
        /// counts for the servers of the zone.
        names_servers: bool,
    },
}

/// What one look found, with what stands in the store.
#[derive(Debug, Clone, Copy)]
pub struct RolloverFacts<'a> {
    pub file: &'a KeyFile,
    /// The serial of the version that brought the step in `file`, `None` while that step is not
    /// settled.
    pub brought: Option<Serial>,
    /// `None` where nobody chose, such as after a restore.
    pub goal: Option<RolloverGoal>,
    pub zone: &'a ZoneSeen,
    pub parent: &'a ParentSeen,
    pub stated: &'a [RolloverStatement],
    /// The key with which the first wait for a DS ended, as [`first_ds_key`] names it, after this look.
    pub ready: Option<[u8; 32]>,
    /// This server proved that the new ZSK of the step in `file` signed nothing, on no other machine
    /// and in no version of before.
    pub is_new_zsk_unused: bool,
    pub lengths: Lengths,
}

/// What a wait waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitKind {
    /// No cache has the DNSKEY set of before.
    Dnskey,
    /// No cache has a record with the signatures of before.
    Signature,
    /// No cache has a DS of the key that goes.
    Ds,
}

/// A wait that has to be over before the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    kind: WaitKind,
    about: StepIdentity,
    length: Duration,
    found: Finding,
}

impl Need {
    pub fn kind(&self) -> WaitKind {
        self.kind
    }

    pub fn about(&self) -> StepIdentity {
        self.about
    }

    /// How much time has to be proved.
    pub fn length(&self) -> Duration {
        self.length
    }

    /// What this look says for the wait.
    pub fn word(&self) -> Word {
        self.found.word
    }

    /// Each server that does not confirm.
    pub fn missing(&self) -> &[Missing] {
        &self.found.missing
    }

    /// Every field has to fit, because a wait of another step or of another kind proves nothing
    /// here.
    fn is_over(&self, waited: &[Waited]) -> bool {
        self.found.word == Word::Confirms
            && waited.iter().any(|waited| {
                waited.kind == self.kind
                    && waited.about == self.about
                    && waited.length == self.length
                    && waited.proved >= self.length
                    && waited.clock == ClockSays::MayEnd
            })
    }
}

/// What the caller has of one wait after it took this look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waited {
    pub kind: WaitKind,
    pub about: StepIdentity,
    /// The length that the wait was started or changed with.
    pub length: Duration,
    /// The time that the zone clock proved for it, with this look.
    pub proved: Duration,
    pub clock: ClockSays,
}

/// Whether the zone clock lets a wait end now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSays {
    MayEnd,
    Held,
}

/// One change of the key file. It is good for the file and the goal that it was judged on, so the
/// caller judges again before it commits, and compares the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverStep {
    about: StepIdentity,
    change: Change,
    leaving: Dnskey<'static>,
    staying: Dnskey<'static>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// The new ZSK signs, and the old one stays in the set.
    ReplaceZsk,
    /// The key that leaves goes out of the file.
    Drop,
}

/// What comes next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// No rollover runs.
    Idle,
    /// The step that the file holds is not settled, so no wait can start.
    NotSettled,
    /// Both keys stay, because the parent can name either one. A person chooses.
    AskGoal,
    /// These waits are not over.
    Waits(Vec<Need>),
    /// The person changes the DS at the parent now, beside the waits that are not over.
    AskPerson { notice: Notice, waits: Vec<Need> },
    /// The step can be done. The notice goes to the person in the same pass: the zone needs a DS
    /// that the parent does not have, and the step does not wait for it.
    Step {
        step: RolloverStep,
        notice: Option<Notice>,
    },
}

/// A look that was judged. It keeps what it judged, so the waits of one look and the evidence of
/// another cannot meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedRollover {
    stage: RolloverStage,
    verdict: Verdict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Idle,
    NotSettled,
    AskGoal,
    Runs(Box<Run>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// What can be done once all of `needs` are over.
    step: RolloverStep,
    needs: Vec<Need>,
    notice: Option<Notice>,
    parent_can_be_stated: bool,
}

/// The two keys of a rollover.
struct Rolling<'a> {
    stage: RolloverStage,
    old: &'a StoredKey,
    new: &'a StoredKey,
}

/// `None` where no rollover runs.
fn rolling(file: &KeyFile) -> Result<Option<Rolling<'_>>, RolloverError> {
    let mut moving = (file.keys().iter()).filter(|key| key.state() != RolloverState::Active);
    let Some(moved) = moving.next() else {
        return Ok(None);
    };
    if moving.next().is_some() {
        return Err(RolloverError::Two);
    }
    let role = moved.key().role();
    // Each role has one active key: `KeyFile::new` refuses all else.
    let active = (file.keys().iter())
        .find(|key| key.key().role() == role && key.state() == RolloverState::Active)
        .ok_or(RolloverError::OtherFile)?;
    let (stage, old, new) = match (role, moved.state()) {
        (KeyRole::Zsk, RolloverState::Outgoing) => (RolloverStage::ZskReplaced, moved, active),
        (KeyRole::Zsk, _) => (RolloverStage::ZskPublished, active, moved),
        (KeyRole::Ksk, _) => (RolloverStage::KskDoubled, active, moved),
        (KeyRole::Csk, _) => (RolloverStage::CskDoubled, active, moved),
    };
    Ok(Some(Rolling { stage, old, new }))
}

/// Judge one look.
pub fn judge_rollover(facts: &RolloverFacts<'_>) -> Result<JudgedRollover, RolloverError> {
    let Some(rolling) = rolling(facts.file)? else {
        return Ok(JudgedRollover {
            stage: RolloverStage::Idle,
            verdict: Verdict::Idle,
        });
    };
    let stage = rolling.stage;
    let judged = |verdict| Ok(JudgedRollover { stage, verdict });
    let Some(brought) = facts.brought else {
        return judged(Verdict::NotSettled);
    };
    let choice = match (stage, facts.goal) {
        // The old ZSK signs nothing more, so only one way is left.
        (RolloverStage::ZskReplaced, _) => RolloverChoice::Finish,
        (_, Some(goal)) => goal.choice,
        // No party outside this server takes part in a ZSK rollover, so to go on is safe.
        (RolloverStage::ZskPublished, None) => RolloverChoice::Finish,
        (RolloverStage::Idle | RolloverStage::KskDoubled | RolloverStage::CskDoubled, None) => {
            return judged(Verdict::AskGoal);
        }
    };
    let (leaving, staying) = match choice {
        RolloverChoice::Finish => (rolling.old, rolling.new),
        RolloverChoice::Cancel => (rolling.new, rolling.old),
    };
    let names_parent = matches!(stage, RolloverStage::KskDoubled | RolloverStage::CskDoubled);
    let named = match names_parent {
        true => Some(DsKeys::new(facts.file, leaving, staying)?),
        false => None,
    };
    let look = Look {
        facts,
        about: StepIdentity {
            file: facts.file.identity(),
            brought,
            goal: facts.goal,
        },
        takes_parent: (named.as_ref()).is_some_and(|keys| !facts.parent.is_against_statement(keys)),
    };
    let (mut notice, mut parent_can_be_stated) = (None, false);
    let (change, needs) = match (stage, choice, &named) {
        (RolloverStage::ZskPublished, RolloverChoice::Finish, _) => {
            (Change::ReplaceZsk, vec![look.dnskey()])
        }
        // A new key that signed nothing is needed by no cache.
        (RolloverStage::ZskPublished, RolloverChoice::Cancel, _) => match facts.is_new_zsk_unused {
            true => (Change::Drop, Vec::new()),
            false => (Change::Drop, vec![look.signature()]),
        },
        (_, _, None) => (Change::Drop, vec![look.signature()]),
        (_, _, Some(keys)) => {
            // A DS of the old key breaks the zone at a server that lacks this key. So in a cancel the
            // person hears nothing until each server has it. Both keys are served, so to wait is safe.
            let is_ready = choice == RolloverChoice::Finish
                || facts.ready.is_some() && facts.ready == first_ds_key(facts.file).ok();
            if is_ready {
                notice = facts.parent.notice(keys, look.parent_is_stated());
            }
            parent_can_be_stated = facts.parent.can_be_stated(keys);
            let mut needs = vec![look.ds(keys)];
            if choice == RolloverChoice::Finish {
                needs.push(look.dnskey());
                if stage == RolloverStage::CskDoubled {
                    needs.push(look.signature());
                }
            }
            (Change::Drop, needs)
        }
    };
    let step = RolloverStep {
        about: look.about,
        change,
        leaving: leaving.key().dnskey().clone(),
        staying: staying.key().dnskey().clone(),
    };
    judged(Verdict::Runs(Box::new(Run {
        step,
        needs,
        notice,
        parent_can_be_stated,
    })))
}

/// The facts of one look, for one step.
struct Look<'a> {
    facts: &'a RolloverFacts<'a>,
    about: StepIdentity,
    /// Whether a statement about the parent counts in this look: the parent names a key that this rollover
    /// changes, and no server of the parent is against the statement.
    takes_parent: bool,
}

impl Look<'_> {
    fn need(&self, kind: WaitKind, length: Duration, found: Finding) -> Need {
        Need {
            kind,
            about: self.about,
            length,
            found,
        }
    }

    fn stated(&self) -> impl Iterator<Item = StatedFact> + '_ {
        let stated = self.facts.stated.iter();
        stated.filter_map(|stated| (stated.about == self.about).then_some(stated.fact))
    }

    fn current(&self) -> Vec<SocketAddr> {
        self.stated()
            .filter_map(|fact| match fact {
                StatedFact::ServerIsCurrent(address) => Some(address),
                StatedFact::ParentNamesStayingKeyAlone { .. } => None,
            })
            .collect()
    }

    fn parent_is_stated(&self) -> bool {
        let mut stated = self.stated();
        self.takes_parent
            && stated.any(|fact| matches!(fact, StatedFact::ParentNamesStayingKeyAlone { .. }))
    }

    /// `found`, which is of the servers of the zone, with what a person stated about the servers that the
    /// parent names. That counts where the statement about the parent does.
    fn of_zone(&self, found: Finding) -> Finding {
        let on_servers = StatedFact::ParentNamesStayingKeyAlone {
            names_servers: true,
        };
        match self.takes_parent && self.stated().any(|fact| fact == on_servers) {
            true => self.facts.zone.against_with_parent(found),
            false => self.facts.zone.against(found),
        }
    }

    fn dnskey(&self) -> Need {
        let RolloverFacts { file, zone, .. } = self.facts;
        let found = (zone.servers).shows_keys(file, self.about.brought, &self.current());
        let found = self.of_zone(found);
        self.need(WaitKind::Dnskey, self.facts.lengths.dnskey, found)
    }

    fn signature(&self) -> Need {
        let RolloverFacts { file, zone, .. } = self.facts;
        let found = (zone.servers).shows_signatures(file, self.about.brought, &self.current());
        let found = self.of_zone(found);
        self.need(WaitKind::Signature, self.facts.lengths.signature, found)
    }

    fn ds(&self, keys: &DsKeys) -> Need {
        let parent = self.facts.parent;
        let length = self
            .facts
            .lengths
            .ds_after(parent.largest_ttl, parent.is_ttl_unknown);
        self.need(
            WaitKind::Ds,
            length,
            parent.left(keys, self.parent_is_stated()),
        )
    }
}

impl JudgedRollover {
    pub fn stage(&self) -> RolloverStage {
        self.stage
    }

    /// The waits to run now. The caller gives the word of each one to its wait at this look, and an
    /// [`Word::OldAgain`] is on the disk before anything else is done.
    pub fn needs(&self) -> &[Need] {
        match &self.verdict {
            Verdict::Runs(run) => &run.needs,
            Verdict::Idle | Verdict::NotSettled | Verdict::AskGoal => &[],
        }
    }

    /// Whether no server of the parent showed something against the statement that it names the key that stays,
    /// and it alone ([`ParentSeen::can_be_stated`]). `false` where the parent names no key that changes.
    pub fn parent_can_be_stated(&self) -> bool {
        matches!(&self.verdict, Verdict::Runs(run) if run.parent_can_be_stated)
    }

    /// What comes next, with what the caller has of each wait after this look. A value of an earlier
    /// look is not told apart from one of now, so the caller gives none.
    pub fn next(self, waited: &[Waited]) -> NextStep {
        let Run {
            step,
            needs,
            notice,
            ..
        } = match self.verdict {
            Verdict::Idle => return NextStep::Idle,
            Verdict::NotSettled => return NextStep::NotSettled,
            Verdict::AskGoal => return NextStep::AskGoal,
            Verdict::Runs(run) => *run,
        };
        let waits: Vec<Need> = (needs.into_iter())
            .filter(|need| !need.is_over(waited))
            .collect();
        if waits.is_empty() {
            return NextStep::Step { step, notice };
        }
        // A DS of the new key proves the zone only where each cache has a set that this key signed.
        let is_early = waits.iter().any(|need| need.kind == WaitKind::Dnskey);
        match notice {
            Some(notice) if !is_early => NextStep::AskPerson { notice, waits },
            _ => NextStep::Waits(waits),
        }
    }
}

impl RolloverStep {
    /// The file that this step takes a private key out of, so the caller keeps that file under another
    /// name. `None` where the new file has each key.
    pub fn retires(&self) -> Option<KeyFileId> {
        (self.change == Change::Drop).then_some(self.about.file)
    }

    /// The file after this step, with `revision`, which the caller took under the lock of the zone. It
    /// refuses another file than the one that the step was judged on.
    pub fn apply(self, file: KeyFile, revision: u64) -> Result<KeyFile, RolloverError> {
        if file.identity() != self.about.file {
            return Err(RolloverError::OtherFile);
        }
        // The old ZSK goes in one more step, and no cancel is left then.
        if self.change == Change::ReplaceZsk && revision >= KeyFile::MAX_REVISION {
            return Err(RolloverError::NoRevisionLeft);
        }
        next_file(file, revision, |keys| {
            keys.into_iter()
                .filter_map(|key| {
                    let public = key.key().dnskey();
                    let state = if *public == self.staying {
                        RolloverState::Active
                    } else if *public != self.leaving {
                        return Some(key);
                    } else if self.change == Change::ReplaceZsk {
                        RolloverState::Outgoing
                    } else {
                        return None;
                    };
                    Some(key.with_state(state))
                })
                .collect()
        })
    }
}

/// `file` with the keys that `change` gives, checked as a whole set. A retired file can have a later
/// revision than `file`, so only the caller knows the next one.
fn next_file(
    file: KeyFile,
    revision: u64,
    change: impl FnOnce(Vec<StoredKey>) -> Vec<StoredKey>,
) -> Result<KeyFile, RolloverError> {
    if revision <= file.revision() {
        return Err(RolloverError::OldRevision);
    }
    let (algorithm, mode, apex) = (file.algorithm(), file.mode(), file.apex().clone());
    let keys = change(file.into_keys());
    KeyFile::new(revision, &apex, algorithm, mode, keys).map_err(RolloverError::Set)
}

/// Where the new key of a rollover is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewKeyOrigin {
    Made,
    /// It can share its key tag with a key of the zone, which costs a check of each signature.
    Imported,
}

/// The first step: the file with `key` as the new key of its role, and with `revision`, which the
/// caller took under the lock of the zone. Each later step needs one more, so a start with too few
/// left is refused.
///
/// A key that was made and has the tag of a key of the zone is refused, and the caller makes
/// another one.
pub fn start_rollover(
    file: KeyFile,
    key: StoredKey,
    origin: NewKeyOrigin,
    revision: u64,
) -> Result<KeyFile, RolloverError> {
    if rolling(&file)?.is_some() {
        return Err(RolloverError::Runs);
    }
    let public = key.key().dnskey();
    let mut keys = file.keys().iter().map(|key| key.key());
    if !keys.clone().any(|other| other.role() == key.key().role()) {
        return Err(RolloverError::OtherRole);
    }
    if key.key().algorithm() != file.algorithm() {
        return Err(RolloverError::OtherAlgorithm);
    }
    if keys
        .clone()
        .any(|other| other.dnskey().public_key() == public.public_key())
    {
        return Err(RolloverError::SameKey);
    }
    if origin == NewKeyOrigin::Made
        && keys.any(|other| other.dnskey().key_tag() == public.key_tag())
    {
        return Err(RolloverError::TagTaken);
    }
    let later_steps = match key.key().role() {
        KeyRole::Zsk => 2,
        KeyRole::Ksk | KeyRole::Csk => 1,
    };
    if revision > KeyFile::MAX_REVISION - later_steps {
        return Err(RolloverError::NoRevisionLeft);
    }
    next_file(file, revision, |mut keys| {
        keys.push(key.with_state(RolloverState::Incoming));
        keys
    })
}

/// Whether a person can choose now. After the second step of a ZSK rollover only one way is left.
pub fn can_choose_goal(file: &KeyFile) -> Result<(), RolloverError> {
    match rolling(file)?.map(|rolling| rolling.stage) {
        None | Some(RolloverStage::Idle) => Err(RolloverError::NoRollover),
        Some(RolloverStage::ZskReplaced) => Err(RolloverError::TooLate),
        Some(
            RolloverStage::ZskPublished | RolloverStage::KskDoubled | RolloverStage::CskDoubled,
        ) => Ok(()),
    }
}
