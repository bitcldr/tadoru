//! The walk of a decided change of signed zones: from its decision to its end.
//!
//! The decision says which generation runs after the change, and for each zone which row, files and
//! keys. So a start that finds one proves these inputs first and then moves on: the key files, the
//! rows that go before the pointer, the pointer, and the other rows. Each step can run twice. An
//! input that is proven wrong ends the change, or one zone of it once the pointer moved. An input
//! that did not read, or a step whose end is not known, moves nothing, and the change waits for the
//! next start.
//!
//! The frame of a thaw goes into its journal after the pointer and before the row of the zone, so the
//! row says that the frame is there. The room of the new versions is proven before the decision
//! (`signing/generation.rs`), and not again here.

use std::collections::BTreeMap;
use std::sync::Arc;

use dns_proto::Name;
use settings::error::ConfigError;
use settings::live::Snapshot;
use state::{
    BaseRow, DecisionKind, HoldCause, HoldWord, JournalPlace, KeyStood, NewHold, SerialWitness,
    SignedFact, SigningBasis, SigningDecision, SigningTarget, StoreError, StoredTarget, TargetRow,
    TargetState,
};
use tadoru_core::{CommandId, Revision, UnixSeconds};
use zone::ZoneId;
use zone::signed_file::{Change, FailureClass, Header};
use zone_store::signed_zones::{SignedUnread, Which, is_there, read as read_version};

use super::end;
use super::key_look::{self, KeyConflict, KeyLook};
use super::key_swap::{self, KeyChange};
use super::owed::failed_with;
use super::source::{How, NoSource, Records};
use super::version::NamedFile;
use crate::command::journal::updates::{Unreplayed, ZoneRecord};
use crate::command::witness::apex_key;
use crate::command::{
    CommandError, ConfigManager, KeyFileFault, KeyFiles, Locked, Run, catalog_sync, validate,
};
use crate::generation::judge::Judged;
use crate::generation::{ConfigGeneration, Marks};

mod keys;
pub(super) mod other_frames;

use other_frames::After;

/// Why a walk stopped before the end of its decision. The decision stays open.
pub(super) struct Waits(pub(super) String);

/// The words of an error for the log, so no value of a file is in them.
macro_rules! waits_for {
    ($($error:ty => |$name:ident| $words:expr;)+) => {
        $(impl From<$error> for Waits {
            fn from($name: $error) -> Self {
                Self($words)
            }
        })+
    };
}

waits_for! {
    StoreError => |error| error.to_string();
    KeyFileFault => |error| error.to_string();
    SignedUnread => |error| error.to_string();
    CommandError => |error| error.logged().to_string();
    ConfigError => |error| CommandError::Invalid(error).logged().to_string();
}

/// What a person does where the journal of a zone keeps its change open.
const PUT_BACK: &str = "Stop the server. Then put the last good copy of `updates.jnl` of the zone \
                        back, from before it was changed, or restore an archive";
/// What a person does where another thing keeps the change of a zone open.
const RESTORE: &str = "Stop the server. Then restore an archive";

impl From<NoSource> for Waits {
    fn from(why: NoSource) -> Self {
        let (NoSource::Wrong { problem, .. } | NoSource::Unknown(problem)) = why;
        Self(problem)
    }
}

fn waits<T>(why: impl Into<String>) -> Result<T, Waits> {
    Err(Waits(why.into()))
}

/// What the inputs of a target say.
enum Proof {
    /// Each one is there. The key file can still wait for its rename.
    Fits(KeyStep),
    /// One is proven wrong.
    Conflict(Conflict),
    /// One did not read, so nothing is known.
    Unknown(String),
}

/// What is left to do for the key file of a target.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStep {
    /// The target needs none, or the one of after is in place.
    None,
    /// The prepared file waits for its rename.
    Waits,
    /// The same, and the old file has its retired name already, so no key file is in place.
    Moved,
}

/// An input of a target that is proven wrong.
struct Conflict {
    problem: String,
    /// Other keys can be the ones of the zone now.
    holds: bool,
    /// As [`KeyStep::Moved`], so the old key file goes back before the change fails.
    moved: bool,
    /// The journal of the zone is what is wrong.
    journal: bool,
    /// Which key file of the zone is in place. The zone goes on with that one.
    stood: KeyStood,
}

impl Conflict {
    /// `stood` is what a look at the key file or a rename of this walk proved.
    fn new(problem: impl Into<String>, stood: KeyStood) -> Self {
        Self {
            problem: problem.into(),
            holds: false,
            moved: false,
            journal: false,
            stood,
        }
    }
}

/// The generation of a decision, read again.
struct Side {
    generation: ConfigGeneration,
    /// The set that it serves.
    served: Snapshot,
    /// Each zone of a target with a source, at the files of the generation.
    at_files: Vec<zone::Zone>,
    /// What this hold of the lock proved of its own change before the decision. Empty for each other
    /// change.
    own: OwnProof,
}

/// What the save of a change proved right before its decision, in the same hold of the lock: its
/// targets and the files of its new versions. It saves the whole reading of the sources and the
/// bodies. What differs from it is no proof of anything, and gets the whole reading. So does each walk
/// in a later hold.
#[derive(Default)]
pub(super) struct OwnProof {
    /// The targets as they were made from the set that the save judged.
    pub(super) targets: Vec<SigningTarget>,
    /// The end of the journal of each target that the save replayed a transaction for, with its history
    /// up to there.
    pub(super) ends: Vec<(ZoneId, JournalPlace, [u8; 32])>,
    pub(super) files: Vec<(ZoneId, Arc<NamedFile>)>,
}

impl OwnProof {
    /// Whether the save made exactly `target`, so its source is the one of the set that was judged.
    /// The frame of a thaw is in no journal at that time, so its target always gets the whole reading.
    fn has(&self, target: &SigningTarget) -> bool {
        target.frames.is_none() && self.targets.contains(target)
    }

    /// The end of the journal of the zone `id` that the save judged, where it has one at hand.
    fn end_of(&self, id: &ZoneId) -> Option<(JournalPlace, [u8; 32])> {
        let own = self.ends.iter().find(|(zone, ..)| zone == id);
        own.map(|(_, place, history)| (*place, *history))
    }

    /// Whether the file of the version of `target` is the one that this process put there.
    fn has_file(&self, command: &CommandId, target: &SigningTarget, id: &ZoneId) -> bool {
        let is_it = |file: &NamedFile| {
            let placed = file.placed.as_ref();
            is_version(&file.header, command, target)
                && placed.is_some_and(|placed| is_there(placed).unwrap_or(false))
        };
        self.has(target) && (self.files.iter()).any(|(zone, file)| zone == id && is_it(file))
    }
}

/// Why the generation of a decision does not give its set.
enum Unserved {
    /// It never will, on this machine and in this build.
    Wrong(String),
    Unknown(String),
}

/// How a call of the store that ends on one zone went.
enum Moved {
    Done,
    /// The store found that the row, the hold or the fact of a zone does not allow it.
    Conflict(String),
}

impl Locked<'_> {
    /// Run `call` on the store with what stands there and `active`, the revision that the pointer
    /// names, and then read the rows again, so each later step sees what the disk can hold. For a
    /// write: where the read fails, what is held stays marked as behind the disk.
    pub(super) fn on_store<T>(
        &self,
        active: Option<Revision>,
        call: impl FnOnce(&SerialWitness, &SigningBasis) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Err(StoreError::Failed {
                operation: "writing the end of a change of signed zones",
                problem: String::from("the serial witness is not open"),
            });
        };
        held.fall_behind();
        let done = held.on_signing(active.map(Revision::value), call);
        held.reload()?;
        done
    }

    /// Go on with the open decision `command`, once. `Ok` says that no target of it is owed: the
    /// store has its end, or only the cleanup of an old key file is left.
    pub(super) fn walk(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let decision = self.decision(command)?;
        if decision.head.end.is_some() {
            return Ok(());
        }
        let DecisionKind::Generation { revision, before } = decision.head.kind else {
            return waits("this build does not carry out a change of its kind");
        };
        let (revision, before) = (Revision::new(revision), before.map(Revision::new));
        let current = self.generations.current()?;
        // A pointer that a power cut can move back is none to move a row on, and a decision that
        // it can take back is none to move a key file on.
        self.generations.sync_pointer()?;
        let decision = match self.proven(&decision, current, now)? {
            Some(decision) if decision.head.end.is_none() => decision,
            Some(_) => return Ok(()),
            None => return waits("the store holds no such decision after its proof"),
        };
        // Its last target settles after the pointer moved. A later generation can run by now, and a
        // cleanup alone must not hold it.
        if current != before && is_settled(&decision) {
            return Ok(());
        }
        if current == before {
            self.before_pointer(&decision, revision, before, now)?;
        } else if current != Some(revision) {
            return waits(format!(
                "the pointer names revision {}, and the change goes from revision {} to {revision}",
                shown(current),
                shown(before),
            ));
        }
        self.after_pointer(command, revision, now)
    }

    fn decision(&self, command: &CommandId) -> Result<SigningDecision, Waits> {
        match self.decision_of(command)? {
            Some(decision) => Ok(decision),
            None => waits("the store holds no such decision"),
        }
    }

    /// The decision of `command` as the store holds it now.
    pub(super) fn decision_of(
        &self,
        command: &CommandId,
    ) -> Result<Option<SigningDecision>, StoreError> {
        #[cfg(test)]
        if let Some(error) = tests::unread() {
            return Err(error);
        }
        let held = self.witness_lock();
        let read = held
            .as_ref()
            .map(|held| held.on_signing(None, |store, _| store.decision(command)));
        read.unwrap_or(Ok(None))
    }

    /// `decision` read again after a write that makes each earlier one durable. A read alone can
    /// give a decision, or its end, that a power cut takes back. The rows are read again with it, so
    /// each zone that they hold stops before a step that can fail.
    pub(super) fn proven(
        &self,
        decision: &SigningDecision,
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<SigningDecision>, StoreError> {
        let first = decision.targets.first();
        let apexes: Vec<Vec<u8>> = first
            .map(|stored| stored.target.apex.clone())
            .into_iter()
            .collect();
        let proved = self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now));
        // Also where the write failed: the read after it can have worked, and it brings each hold.
        self.stop_held();
        proved?;
        self.decision_of(&decision.head.command)
    }

    /// The steps up to the move of the pointer. One input that is proven wrong ends the whole
    /// change, and one that did not read moves nothing. Where the change failed here, its end is in
    /// the store.
    fn before_pointer(
        &self,
        decision: &SigningDecision,
        revision: Revision,
        before: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let command = &decision.head.command;
        let fail = |problem: &str, stood: &[(Vec<u8>, KeyStood)]| -> Result<(), Waits> {
            let new: Vec<&str> = owed(decision)
                .filter(|target| target.key_before != target.key_after)
                .filter(|target| stood.contains(&(target.apex.clone(), KeyStood::After)))
                .map(|target| target.zone_or_empty())
                .collect();
            // The key first, because the store cuts a long text at its end.
            let problem = match new.is_empty() {
                true => problem.to_owned(),
                false => format!(
                    "the new key file is in place all the same, and it stays: {}. {problem}",
                    new.join(", ")
                ),
            };
            self.twice(before, now, &decision.targets, |store, basis| {
                store.fail_decision(command, (&problem, stood), basis, now)
            })?;
            Ok(())
        };
        let (side, mut wrong) = match self.side(decision, revision) {
            Ok(side) => (Some(side), None),
            Err(Unserved::Wrong(problem)) => (None, Some(problem)),
            Err(Unserved::Unknown(problem)) => return waits(problem),
        };
        let keys = self.open_keys(&decision.targets)?;
        let keys = keys.as_deref();
        let mut renames = Vec::new();
        let mut holds = Vec::new();
        let mut moved = Vec::new();
        let mut stood = Vec::new();
        for target in owed(decision) {
            let proof = match &side {
                Some(side) => self.proof(command, target, side, keys),
                None => keys_alone(target, keys),
            };
            match proof {
                Proof::Unknown(problem) => return waits(problem),
                Proof::Conflict(Conflict {
                    problem,
                    holds: hold,
                    moved: has_moved,
                    stood: is,
                    ..
                }) => {
                    stood.push((target.apex.clone(), is));
                    if hold {
                        holds.push(target);
                    }
                    if has_moved {
                        moved.push(target);
                    }
                    wrong.get_or_insert(problem);
                }
                Proof::Fits(KeyStep::None) => stood.push((target.apex.clone(), KeyStood::After)),
                Proof::Fits(step) => {
                    stood.push((target.apex.clone(), KeyStood::NotAfter));
                    if step == KeyStep::Moved {
                        moved.push(target);
                    }
                    renames.push(target);
                }
            }
        }
        // A change that fails leaves each zone the key file that it had.
        let put_back = || moved.iter().try_for_each(|target| put_back(keys, target));
        let side = match (side, wrong) {
            (Some(side), None) => side,
            (_, wrong) => {
                // The hold first: after a cut between the two, the zone does not serve on.
                self.hold(before, &holds, &decision.targets, now)?;
                put_back()?;
                return fail(&wrong.unwrap_or_default(), &stood);
            }
        };
        // A failure here ends the change also where a new key file is in place already: that file
        // stays, the zone serves its old version on, and a change that waited for a port would hold
        // every other writer.
        if let Some(preflight) = &self.preflight
            && let Err(problem) = preflight.preflight_for(&side.served, command)
        {
            put_back()?;
            return fail(&problem.to_string(), &stood);
        }

        for target in renames {
            swap_keys(keys, target)?;
        }
        // Each new key file is in place now, so a zone goes on with it whatever comes.
        for (_, stood) in &mut stood {
            *stood = KeyStood::After;
        }
        // A target with a frame waits for the frame, which comes after the pointer. So does the end
        // of signing of a zone, whose signed version serves until then.
        for target in owed(decision) {
            if !matches!(target.row, TargetRow::Unsigned(_))
                || target.frames.is_some()
                || target.fact == SignedFact::End
            {
                continue;
            }
            let moved = match self.source(target, &side, How::Append) {
                Ok(()) => self.settle_target(before, command, target, now)?,
                Err(NoSource::Wrong { problem, .. }) => Moved::Conflict(problem),
                Err(NoSource::Unknown(problem)) => return waits(problem),
            };
            if let Moved::Conflict(problem) = moved {
                return fail(&problem, &stood);
            }
        }
        if let Some(row) = self.control.get(command)?
            && catalog_sync::is_sync_summary(&row.summary)
        {
            let files = self.generations.files(revision)?;
            self.staged_fresh_removed(before.map(Revision::value), &files, &side.served)?;
        }
        self.generations
            .activate(self.generations.reopen(&side.generation)?)?;
        self.generations.sync_pointer()?;
        Ok(())
    }

    /// The steps after the move of the pointer. Each zone goes its own way: one that is proven wrong
    /// fails alone where it can, and any other one stays owed. The files of a zone that thaws are
    /// thawed already, and nothing but this decision appends its frame. So it fails only once its
    /// frame is in the journal, and until then it stays owed too.
    fn after_pointer(
        &self,
        command: &CommandId,
        revision: Revision,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let decision = self.decision(command)?;
        if is_settled(&decision) {
            return Ok(());
        }
        let side = match self.side(&decision, revision) {
            Ok(side) => side,
            Err(Unserved::Unknown(problem)) => return waits(problem),
            // Its words can hold a value of a file, and this one goes to the log. The start itself
            // says what is wrong with the generation that runs.
            Err(Unserved::Wrong(_)) => {
                return waits(format!(
                    "revision {revision} runs and does not give its zones"
                ));
            }
        };
        let after = self.goes_after_others((command, &decision), &side, now);
        let decision = match after.is_changed {
            true => self.decision(command)?,
            false => decision,
        };
        let keys = self.open_keys(&decision.targets)?;
        let keys = keys.as_deref();
        let at = Some(revision);
        let mut left = None;
        let mut by_hand = false;
        for target in owed(&decision) {
            if let Some(problem) = After::why(&after.later, &target.apex) {
                left.get_or_insert_with(|| problem.to_owned());
                continue;
            }
            // A frame that went in at this pass is on the disk, and no second write puts it at risk.
            let mut is_framed = target.frames.is_none();
            let mut conflict = match self.proof(command, target, &side, keys) {
                Proof::Unknown(problem) => {
                    left.get_or_insert(problem);
                    continue;
                }
                Proof::Conflict(conflict) => conflict,
                Proof::Fits(step) => {
                    if step != KeyStep::None
                        && let Err(Waits(problem)) = swap_keys(keys, target)
                    {
                        left.get_or_insert(problem);
                        continue;
                    }
                    // The frame first: the row that is done says that it is synced.
                    match self.source(target, &side, How::Append) {
                        Ok(()) => {
                            is_framed = true;
                            match self.settle_target(at, command, target, now)? {
                                Moved::Done => continue,
                                Moved::Conflict(problem) => Conflict::new(
                                    format!("zone {}: {problem}", target.zone_or_empty()),
                                    KeyStood::After,
                                ),
                            }
                        }
                        Err(NoSource::Wrong { problem, journal }) => Conflict {
                            journal,
                            ..Conflict::new(problem, KeyStood::After)
                        },
                        Err(NoSource::Unknown(problem)) => {
                            left.get_or_insert(problem);
                            continue;
                        }
                    }
                }
            };
            if conflict.holds {
                self.hold(at, &[target], &decision.targets, now)?;
            }
            if target.can_fail_alone() {
                let framed = match is_framed {
                    true => Ok(()),
                    false => self.source(target, &side, How::Append),
                };
                match framed {
                    Ok(()) => {
                        if conflict.moved
                            && let Err(Waits(problem)) = put_back(keys, target)
                        {
                            left.get_or_insert(problem);
                            continue;
                        }
                        let has_new_key = conflict.stood == KeyStood::After
                            && target.key_before != target.key_after;
                        let problem = failed_with(&conflict.problem, has_new_key);
                        let failure = (problem.as_str(), Some(conflict.stood));
                        self.twice(at, now, &decision.targets, |store, basis| {
                            store
                                .fail_target(command, &target.apex, failure, basis, now)
                                .map(drop)
                        })?;
                        continue;
                    }
                    Err(NoSource::Unknown(problem)) => {
                        left.get_or_insert(problem);
                        continue;
                    }
                    Err(NoSource::Wrong { problem, journal }) => {
                        conflict = Conflict {
                            journal,
                            ..Conflict::new(problem, conflict.stood)
                        };
                    }
                }
            }
            if let Some(why) = After::why(&after.by_hand, &target.apex) {
                conflict.problem = format!("{}, and {why}", conflict.problem);
            }
            // Only a change of a file by hand gives this, and only a person ends it.
            tracing::error!(
                %command,
                zone = target.zone_or_empty(),
                problem = conflict.problem,
                "a zone keeps its change of signed zones open, and no other change is taken. {}",
                if conflict.journal { PUT_BACK } else { RESTORE },
            );
            by_hand = true;
        }
        match (is_settled(&self.decision(command)?), left) {
            (true, _) => Ok(()),
            (false, Some(problem)) => waits(problem),
            (false, None) if by_hand => waits("a zone waits for a person"),
            (false, None) => waits("a zone of it is still owed"),
        }
    }

    /// Run `call` on the store, and once more after a failure whose end is not known. Before the
    /// second time the rows of `targets` are proven, which makes each earlier write durable or
    /// fails.
    fn twice<T>(
        &self,
        active: Option<Revision>,
        now: UnixSeconds,
        targets: &[StoredTarget],
        call: impl Fn(&SerialWitness, &SigningBasis) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        match self.on_store(active, &call) {
            Err(error) if !matches!(error, StoreError::SigningConflict { .. }) => {
                tracing::warn!(%error, "a write of a change of signed zones is tried once more");
                let apexes: Vec<Vec<u8>> = targets.iter().map(|t| t.target.apex.clone()).collect();
                self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
                self.on_store(active, &call)
            }
            done => done,
        }
    }

    fn settle_target(
        &self,
        active: Option<Revision>,
        command: &CommandId,
        target: &SigningTarget,
        now: UnixSeconds,
    ) -> Result<Moved, StoreError> {
        let apexes = std::slice::from_ref(&target.apex);
        let call =
            |store: &SerialWitness, basis: &SigningBasis| store.settle(command, apexes, basis, now);
        let done = match self.on_store(active, call) {
            Err(error) if !matches!(error, StoreError::SigningConflict { .. }) => {
                self.on_store(active, |store, basis| store.prove_rows(apexes, basis, now))?;
                self.on_store(active, call)
            }
            done => done,
        };
        match done {
            Ok(_) => Ok(Moved::Done),
            Err(StoreError::SigningConflict { problem, .. }) => Ok(Moved::Conflict(problem)),
            Err(error) => Err(error),
        }
    }

    pub(super) fn hold(
        &self,
        active: Option<Revision>,
        held: &[&SigningTarget],
        targets: &[StoredTarget],
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if held.is_empty() {
            return Ok(());
        }
        let holds: Vec<NewHold> = held
            .iter()
            .map(|target| NewHold {
                apex: target.apex.clone(),
                word: HoldWord::Node,
            })
            .collect();
        let held = self.twice(active, now, targets, |store, basis| {
            store.hold(&holds, HoldCause::KeyFile, basis, now)
        });
        // The held zone answers nothing from now on, however the change goes on. A write that has no
        // known end can have made the hold, and then a read after it can show it.
        self.stop_held();
        held.map(|_| ())
    }

    /// The key files, where a target of `targets` that is owed needs them.
    fn open_keys(&self, targets: &[StoredTarget]) -> Result<Option<Box<dyn KeyFiles>>, Waits> {
        let needs = |stored: &StoredTarget| {
            stored.state == TargetState::Owed && !matches!(KeyChange::of(&stored.target), Ok(None))
        };
        if !targets.iter().any(needs) {
            return Ok(None);
        }
        match &self.key_files {
            Some(open) => Ok(Some(open()?)),
            None => waits("nothing opens the key files in this process"),
        }
    }

    /// The generation `revision` of `decision`, as the ledger recorded it and as the disk holds it,
    /// with the set that it serves.
    fn side(&self, decision: &SigningDecision, revision: Revision) -> Result<Side, Unserved> {
        super::run::hooks::read("proof");
        let unknown = |Waits(problem)| Unserved::Unknown(problem);
        let row = self.control.get(&decision.head.command);
        let row = row.map_err(|error| unknown(error.into()))?;
        let recorded = row
            .filter(|row| row.revision == Some(revision))
            .map(|row| ConfigManager::record_in(revision, row))
            .transpose()
            .map_err(|error| Unserved::Wrong(error.to_string()))?;
        let Some((generation, _)) = recorded.flatten() else {
            return Err(Unserved::Wrong(format!(
                "the ledger has no record of revision {revision}"
            )));
        };
        match self.generations.judge(&generation) {
            Judged::Whole => {}
            Judged::Conflict(error) => return Err(Unserved::Wrong(error.to_string())),
            Judged::Unread(error) => return Err(unknown(error.into())),
        }
        // Each file has the digest that the save recorded, so the set that it judged is the one that
        // these files give. A target that the save did not make needs its zone at the files.
        if let Some((served, own)) = self.own_proof(&decision.head.command, &generation)
            && (decision.targets.iter().map(|one| &one.target))
                .all(|one| own.has(one) && self.journal_is_marked(one, &generation))
        {
            return Ok(Side {
                generation,
                served,
                at_files: Vec::new(),
                own,
            });
        }
        super::run::hooks::read("set");
        let files = self
            .generations
            .files(revision)
            .map_err(|error| unknown(error.into()))?;
        let new = settings::cross_file::Judged::New;
        let rows = self.rows_after(decision);
        let checked = validate(&files, &self.roots, revision, new, &rows)
            .map_err(|error| Unserved::Wrong(error.to_string()))?;
        let marks = Marks {
            zones: generation.journals.clone(),
            unmarked: generation.unmarked.clone(),
            thaws: generation.thaws.clone(),
            moves: generation.moves.clone(),
            catalogs: generation.catalogs.clone(),
        };
        let needs_source = |zone: &&zone::Zone| {
            decision.targets.iter().any(|stored| {
                let target = &stored.target;
                target.source.is_some() && target.zone_or_empty() == zone.id().as_str()
            })
        };
        let at_files = checked.zones.iter().filter(needs_source).cloned().collect();
        // No zone counts as changed, so a journal that the reading stops shows at its target.
        let (served, _) = self
            .replay_for_generation(checked, &marks, &|_| false, Run::Dry)
            .map_err(|error| match error {
                Unreplayed::Unread(error) => unknown(error.into()),
                Unreplayed::Refused(error) => Unserved::Wrong(error.to_string()),
            })?;
        Ok(Side {
            generation,
            served,
            at_files,
            own: OwnProof::default(),
        })
    }

    /// The rows with the unsigned ones of `decision` over them. A catalog zone has no serial in its
    /// files, so it is built at the serial of its row. With the row of before, a build in a later
    /// second gives other records than the ones of the target.
    fn rows_after(
        &self,
        decision: &SigningDecision,
    ) -> impl Fn(&Name<'_>) -> Option<zone::Witnessed> {
        let after: BTreeMap<&[u8], zone::Witnessed> = decision
            .targets
            .iter()
            .filter(|stored| stored.state != TargetState::Failed)
            .filter_map(|StoredTarget { target, .. }| {
                let TargetRow::Unsigned(row) = &target.row else {
                    return None;
                };
                let digest = zone::ContentDigest::new(row.digest);
                let first = match &target.base {
                    Some(base) => base.serial,
                    None => row.serial,
                };
                let row = zone::Witnessed::new(
                    first,
                    row.serial,
                    Some(digest),
                    row.digest_version,
                    zone::RowState::Served,
                );
                let row = row.ok()?;
                Some((target.apex.as_slice(), row))
            })
            .collect();
        let rows = self.rows();
        move |apex| match after.get(apex_key(apex).as_slice()) {
            Some(row) => Some(*row),
            None => rows(apex),
        }
    }

    /// Each zone of the ended change `decision` that is done and whose records are not the ones of
    /// the change any more, with why. `revision` runs. A read that failed counts too, because the
    /// zone can then serve what its files do not hold.
    pub(super) fn unproven(
        &self,
        decision: &SigningDecision,
        revision: Revision,
    ) -> Result<Vec<(ZoneId, String)>, Waits> {
        let side = match self.side(decision, revision) {
            Ok(side) => side,
            Err(Unserved::Unknown(problem)) => return waits(problem),
            Err(Unserved::Wrong(_)) => {
                return waits(format!(
                    "revision {revision} runs and does not give its zones"
                ));
            }
        };
        let done = decision
            .targets
            .iter()
            .filter(|stored| stored.state == TargetState::Done);
        let wrong = done.filter_map(|stored| {
            // The row of the target says that its frame was synced, so the journal on the disk has to
            // hold it. A frame made in memory proves nothing here, and a cheaper proof of the
            // publication has to look for the frame on the disk too.
            let why = self.source(&stored.target, &side, How::OnDisk).err()?;
            let (NoSource::Wrong { problem, .. } | NoSource::Unknown(problem)) = why;
            Some((ZoneId::new(stored.target.zone_or_empty()).ok()?, problem))
        });
        Ok(wrong.collect())
    }

    /// What the inputs of `target` say. A key file that the target needs is looked at also beside
    /// another input that is wrong, because the change then ends, and before that other keys in place
    /// must hold the zone, and an old key file that moved goes back. A held zone needs no signed
    /// file, and a key file only where the change brings another one. One that goes needs neither.
    fn proof(
        &self,
        command: &CommandId,
        target: &SigningTarget,
        side: &Side,
        keys: Option<&dyn KeyFiles>,
    ) -> Proof {
        let (id, apex) = match zone_of(target) {
            Ok(zone) => zone,
            Err(problem) => return Proof::Unknown(problem.to_owned()),
        };
        with_keys(
            self.inputs(command, target, side, (&id, &apex)),
            target,
            keys,
        )
    }

    /// What the inputs of `target` say, all but its key file.
    fn inputs(
        &self,
        command: &CommandId,
        target: &SigningTarget,
        side: &Side,
        (id, apex): (&ZoneId, &Name<'_>),
    ) -> Result<(), NoSource> {
        let wrong = |problem: &str| NoSource::Wrong {
            problem: format!("zone {id}: {problem}"),
            journal: false,
        };
        if !self.row_fits(target) {
            return Err(wrong(
                "the row of its serial is not the one that the change starts from",
            ));
        }
        self.source(target, side, How::Prove)?;
        if !matches!(target.row, TargetRow::Signed(_)) {
            return Ok(());
        }
        if side.own.has_file(command, target, id) {
            return Ok(());
        }
        super::run::hooks::read("body");
        match self.version_there(command, target, (id, apex)) {
            Ok(true) => Ok(()),
            Ok(false) => Err(wrong("its signed version is not there")),
            Err(problem) => Err(NoSource::Unknown(problem)),
        }
    }

    /// Whether the records that `target` makes its zone from are there, or their append. A zone that
    /// goes has none.
    fn source(&self, target: &SigningTarget, side: &Side, how: How) -> Result<(), NoSource> {
        if target.source.is_none() && target.frames.is_none() {
            return Ok(());
        }
        let id = target.zone_or_empty();
        let named = |problem: String| format!("zone {id}: {problem}");
        let gone = || NoSource::Wrong {
            problem: named(String::from("its records are not the ones of the change")),
            journal: false,
        };
        let zone = ZoneId::new(id).map_err(|_| gone())?;
        let files = side.at_files.iter().find(|one| *one.id() == zone);
        let records = match files {
            Some(files) => Records::Read(files),
            None if side.own.has(target) => Records::Judged(side.own.end_of(&zone)),
            None => return Err(gone()),
        };
        let recorded = ZoneRecord::in_generation(&side.generation, &zone);
        let revision = side.generation.revision;
        self.target_source(target, (&zone, records), (recorded, revision), how)
            .map_err(|why| match why {
                NoSource::Wrong { problem, journal } => NoSource::Wrong {
                    problem: named(problem),
                    journal,
                },
                NoSource::Unknown(problem) => NoSource::Unknown(named(problem)),
            })
    }

    /// Whether the row at the apex of `target` is the one that it replaces, or has its value. An update
    /// can move the row of a zone that gets a key file alone.
    fn row_fits(&self, target: &SigningTarget) -> bool {
        if target.is_key_alone() {
            return true;
        }
        let held = self.witness_lock();
        let stands = held.as_ref().and_then(|held| held.row_at(&target.apex));
        let stands = stands.map(|row| BaseRow {
            serial: row.serial,
            digest: row.digest,
            digest_version: row.digest_version,
        });
        let new = match target.row {
            TargetRow::Signed(new) | TargetRow::Unsigned(new) => Some(BaseRow {
                serial: new.serial,
                digest: Some(new.digest),
                digest_version: new.digest_version,
            }),
            TargetRow::Stays => None,
        };
        stands == target.base || (new.is_some() && stands == new)
    }

    /// Whether the signed version of `target` stands whole, prepared or committed. A file that is
    /// damaged or of another change is not it, and neither is a link, a directory or a pipe there.
    ///
    /// # Errors
    ///
    /// The words of a read that failed, where the other name does not hold the version.
    fn version_there(
        &self,
        command: &CommandId,
        target: &SigningTarget,
        (id, apex): (&ZoneId, &Name<'_>),
    ) -> Result<bool, String> {
        let mut unread = None;
        for which in [Which::Next, Which::Committed] {
            match read_version(&self.roots.state.path, id, apex, which) {
                Ok(Some(file)) if is_version(file.header(), command, target) => return Ok(true),
                Ok(_) => {}
                Err(error) if end::is_no_version(&error) => {}
                Err(error) if error.class() == FailureClass::Temporary => {
                    unread = Some(format!("zone {id}: {error}"));
                }
                Err(_) => {}
            }
        }
        unread.map_or(Ok(false), Err)
    }
}

/// The zone and the apex that `target` names, or why its record names none.
pub(super) fn zone_of(target: &SigningTarget) -> Result<(ZoneId, Name<'_>), &'static str> {
    let Ok(id) = ZoneId::new(target.zone_or_empty()) else {
        return Err("the record of the change names no zone");
    };
    match Name::parse(&target.apex, 0) {
        Ok((apex, end)) if end == target.apex.len() => Ok((id, apex)),
        _ => Err("the record of the change names no apex"),
    }
}

/// `inputs`, what the other inputs of `target` say, with its key file.
fn with_keys(
    inputs: Result<(), NoSource>,
    target: &SigningTarget,
    keys: Option<&dyn KeyFiles>,
) -> Proof {
    let (problem, journal) = match inputs {
        Ok(()) => return keys_alone(target, keys),
        Err(NoSource::Unknown(problem)) => return Proof::Unknown(problem),
        Err(NoSource::Wrong { problem, journal }) => (problem, journal),
    };
    match keys_alone(target, keys) {
        Proof::Unknown(problem) => Proof::Unknown(problem),
        Proof::Fits(step) => {
            let stood = match step {
                KeyStep::None => KeyStood::After,
                KeyStep::Waits | KeyStep::Moved => KeyStood::NotAfter,
            };
            Proof::Conflict(Conflict {
                moved: step == KeyStep::Moved,
                journal,
                ..Conflict::new(problem, stood)
            })
        }
        Proof::Conflict(of_keys) => Proof::Conflict(Conflict {
            problem,
            journal,
            ..of_keys
        }),
    }
}

/// What the key file of `target` says, where the target needs one. A record that names no zone has
/// no place to look at, so nothing is known. One with a retired name that does not read fails, but
/// only after the look says which key file is in place.
fn keys_alone(target: &SigningTarget, keys: Option<&dyn KeyFiles>) -> Proof {
    let (change, no_name) = match KeyChange::of(target) {
        Ok(Some(change)) => (change, None),
        Ok(None) => return Proof::Fits(KeyStep::None),
        Err((change, problem)) => (change, Some(problem)),
    };
    let (id, apex) = match zone_of(target) {
        Ok(zone) => zone,
        Err(problem) => return Proof::Unknown(problem.to_owned()),
    };
    let Some(keys) = keys else {
        return Proof::Unknown(String::from("the key files are not open"));
    };
    let look = key_look::look(keys, &id, &apex, &change);
    if let Some(problem) = no_name {
        let (stood, holds) = match look {
            KeyLook::Failed(fault) => return Proof::Unknown(format!("zone {id}: {fault}")),
            KeyLook::There => (KeyStood::After, false),
            KeyLook::Fits | KeyLook::Moved => (KeyStood::NotAfter, false),
            KeyLook::Conflict(why) => (KeyStood::NotAfter, why.holds() && !target.is_key_alone()),
        };
        return Proof::Conflict(Conflict {
            holds,
            ..Conflict::new(format!("zone {id}: {problem}"), stood)
        });
    }
    match look {
        KeyLook::There => Proof::Fits(KeyStep::None),
        KeyLook::Fits => Proof::Fits(KeyStep::Waits),
        KeyLook::Moved => Proof::Fits(KeyStep::Moved),
        KeyLook::Conflict(why) => {
            let at = way_out(keys, &id, &change, why);
            Proof::Conflict(Conflict {
                // No version of a zone that gets a key file alone was signed with the file in place.
                holds: why.holds() && !target.is_key_alone(),
                ..Conflict::new(format!("zone {id}: {why}{at}"), KeyStood::NotAfter)
            })
        }
        KeyLook::Failed(fault) => Proof::Unknown(format!("zone {id}: {fault}")),
    }
}

/// What the words of the conflict `why` need after them: the file that is missing, what is known of
/// the retired one, and the next step of a person. A retired file that was not proven can be the only
/// copy of the key of the zone, so the text tells a person to keep it.
fn way_out(keys: &dyn KeyFiles, id: &ZoneId, change: &KeyChange, why: KeyConflict) -> String {
    let copy = "put keys.toml back from a copy";
    match (
        why,
        change.retires.as_ref().map(|name| (name, name.as_str())),
    ) {
        (KeyConflict::NameTaken, Some((_, name))) => format!(" ({name})"),
        (KeyConflict::HalfMoved, Some((_, name))) => format!(
            ". keys.toml is missing. To use the old key again, stop the server and rename {name} to \
             keys.toml"
        ),
        (KeyConflict::NotPrepared, _) => String::from(
            ". keys.toml.next is missing. keys.toml is the key file of before and stays, so make \
             the change again",
        ),
        (KeyConflict::Missing, Some((retired, name))) => {
            let reason = match keys.retired_as(id, retired) {
                Ok(None) => {
                    return format!(
                        ". keys.toml is missing, and {name} is not there. Stop the server and {copy}"
                    );
                }
                Ok(Some(_)) => String::from("it does not have the octets that this change names"),
                Err(fault) => fault.to_string(),
            };
            format!(
                ". keys.toml is missing, and {name} was not proven to be the key file of before: \
                 {reason}. Do not delete {name}. Stop the server, correct what the reason names, and \
                 rename {name} to keys.toml if it is that file. Only if it is not, {copy}"
            )
        }
        (KeyConflict::Missing, None) => {
            format!(". If the zone had a key file, stop the server and {copy}")
        }
        _ => String::new(),
    }
}

/// Whether `file` is the version that `command` made for `target`.
fn is_version(header: &Header, command: &CommandId, target: &SigningTarget) -> bool {
    let TargetRow::Signed(new) = target.row else {
        return false;
    };
    let version = header.version();
    let made = header.made();
    version.serial == new.serial
        && version.digest.octets() == new.digest
        && target.source == Some(header.source().octets())
        && target.key_after == Some(made.key)
        && matches!(&made.change, Change::Decision { command: by } if by == command.as_str())
}

/// Put the prepared key file of `target` in its place. After an error the next walk looks again and
/// takes what it finds.
fn swap_keys(keys: Option<&dyn KeyFiles>, target: &SigningTarget) -> Result<(), Waits> {
    swap_keys_while(keys, target, &|| true).map(drop)
}

/// The same where `stands` still says so right before the new file moves. `false` says that the file
/// did not move.
fn swap_keys_while(
    keys: Option<&dyn KeyFiles>,
    target: &SigningTarget,
    stands: &dyn Fn() -> bool,
) -> Result<bool, Waits> {
    on_keys(keys, target, |files, id, change| {
        key_swap::swap_keys(files, id, change, stands)
    })
}

/// Give the old key file of `target` its place again, because the change fails.
fn put_back(keys: Option<&dyn KeyFiles>, target: &SigningTarget) -> Result<(), Waits> {
    on_keys(keys, target, key_swap::put_back)
}

fn on_keys<T>(
    keys: Option<&dyn KeyFiles>,
    target: &SigningTarget,
    step: impl FnOnce(&dyn KeyFiles, &ZoneId, &KeyChange) -> Result<T, KeyFileFault>,
) -> Result<T, Waits> {
    let (Some(keys), Ok(Some(change))) = (keys, KeyChange::of(target)) else {
        return waits("the key files are not open");
    };
    let Ok(id) = ZoneId::new(target.zone_or_empty()) else {
        return waits("the record of the change names no zone");
    };
    step(keys, &id, &change).map_err(|fault| Waits(format!("zone {id}: {fault}")))
}

fn owed(decision: &SigningDecision) -> impl Iterator<Item = &SigningTarget> {
    let owed = |stored: &&StoredTarget| stored.state == TargetState::Owed;
    decision
        .targets
        .iter()
        .filter(owed)
        .map(|stored| &stored.target)
}

/// Whether `decision` ended, or has only the cleanup of an old key file left.
pub(super) fn is_settled(decision: &SigningDecision) -> bool {
    decision.head.end.is_some() || owed(decision).next().is_none()
}

fn shown(revision: Option<Revision>) -> String {
    revision.map_or_else(|| String::from("none"), |revision| revision.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
