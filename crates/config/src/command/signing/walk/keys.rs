//! The walk of a decided change of the keys of one zone. It moves no pointer, so each input that is
//! proven wrong ends the whole change, before the rename of the key file and after it.

use state::{DecisionKind, KeyStood, SigningTarget, StoredTarget, TargetRow};
use tadoru_core::{CommandId, Revision, UnixSeconds};
use zone::Zone;

use super::{
    Conflict, KeyStep, Moved, NoSource, Proof, Waits, keys_alone, owed, put_back, swap_keys_while,
    waits, with_keys, zone_of,
};
use crate::command::signing::owed::failed_with;
use crate::command::signing::renew::shared;
use crate::command::signing::rollover::Grounds;
use crate::command::signing::turn::hooks;
use crate::command::signing::unsettled::Open;
use crate::command::{KeyFiles, Locked};

/// How often one walk tries the rename of the key file. Each try after the first looks again.
const TRIES: usize = 2;
/// Why a step of a rollover fails that waited too long for its key file.
const OLD_LOOK: &str = "its key file was not in place in time. The last look at the servers is too old \
                        now, or a later look saw the old keys. The zone keeps its keys, and the next look judges the step again";

impl Locked<'_> {
    /// Go on with the open change of keys `command`, once. `Ok` says that the store has its end.
    ///
    /// Where the new key file is not in its place and `grounds` do not stand any more, the change fails.
    /// A server can show the old keys again since the last look, and the zone needs them then. Once the
    /// new file is in its place, the change goes on.
    pub(in crate::command::signing) fn walk_keys(
        &self,
        command: &CommandId,
        grounds: Grounds,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let decision = self.decision(command)?;
        if decision.head.end.is_some() {
            return Ok(());
        }
        if decision.head.kind != DecisionKind::Keys {
            return waits("the decision is no change of keys");
        }
        let active = self.generations.current()?;
        // The row must stand beside no pointer that a power cut takes back.
        self.generations.sync_pointer()?;
        let decision = match self.proven(&decision, active, now)? {
            Some(decision) if decision.head.end.is_none() => decision,
            Some(_) => return Ok(()),
            None => return waits("the store holds no such decision after its proof"),
        };
        let Some(target) = owed(&decision).next() else {
            return Ok(());
        };
        // No build writes one, so what the change was is not known, and nothing says that it is made.
        let names_none = |target: &SigningTarget| {
            let after = target.key_after;
            after.is_none_or(|to| target.key_before == Some(to))
        };
        if owed(&decision).any(names_none) {
            return waits("the record of the change names no new key file");
        }
        let keys = self.open_keys(&decision.targets)?;
        let keys = keys.as_deref();
        let fails = |conflict: Conflict| {
            let of = (command, target, &decision.targets[..]);
            self.fail_keys(active, of, conflict, keys, now)
        };
        let mut step = match with_keys(self.inputs_of_keys(command, target), target, keys) {
            Proof::Unknown(problem) => return waits(problem),
            Proof::Conflict(conflict) => return fails(conflict),
            Proof::Fits(step) => step,
        };
        // A new key file that is in its place stays there, whoever asked for it.
        let grounds = match step {
            KeyStep::None => grounds,
            _ => self.grounds_by_origin(command, grounds)?,
        };
        let clock = self.signing_clock.get().map(|clock| &**clock);
        // The look can get too old between two tries or while the old file gets its retired name, and
        // another look can see the old keys.
        let stands = || grounds.still_stand(clock, &self.renewal_marks.old_seen, &target.apex);
        let fell = |moved| {
            fails(Conflict {
                moved,
                ..Conflict::new(
                    format!("zone {}: {OLD_LOOK}", target.zone_or_empty()),
                    KeyStood::NotAfter,
                )
            })
        };
        let mut tries = 0;
        while step != KeyStep::None {
            if !stands() {
                return fell(step == KeyStep::Moved);
            }
            tries += 1;
            step = match swap_keys_while(keys, target, &stands) {
                Ok(true) => KeyStep::None,
                Ok(false) => return fell(true),
                Err(failed) if tries == TRIES => return Err(failed),
                Err(_) => match keys_alone(target, keys) {
                    Proof::Unknown(problem) => return waits(problem),
                    Proof::Conflict(conflict) => return fails(conflict),
                    Proof::Fits(step) => step,
                },
            };
        }
        match self.settle_target(active, command, target, now)? {
            Moved::Done => Ok(()),
            Moved::Conflict(problem) => fails(Conflict::new(
                format!("zone {}: {problem}", target.zone_or_empty()),
                KeyStood::After,
            )),
        }
    }

    /// End the change for `conflict`: the hold first, then the old key file, then its record.
    fn fail_keys(
        &self,
        active: Option<Revision>,
        (command, target, targets): (&CommandId, &SigningTarget, &[StoredTarget]),
        conflict: Conflict,
        keys: Option<&dyn KeyFiles>,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        if conflict.holds {
            self.hold(active, &[target], targets, now)?;
        }
        if conflict.moved {
            put_back(keys, target)?;
        }
        let stood = [(target.apex.clone(), conflict.stood)];
        let problem = failed_with(&conflict.problem, conflict.stood == KeyStood::After);
        self.twice(active, now, targets, |store, basis| {
            store.fail_decision(command, (&problem, &stood), basis, now)
        })?;
        Ok(())
    }

    /// What the inputs of `target` say, all but its key file. The set of the clients has the source
    /// of the version. A start has no set yet, and judges the version against its source itself.
    fn inputs_of_keys(&self, command: &CommandId, target: &SigningTarget) -> Result<(), NoSource> {
        let (id, apex) = match zone_of(target) {
            Ok(zone) => zone,
            Err(problem) => return Err(NoSource::Unknown(problem.to_owned())),
        };
        let wrong = |problem: &str| NoSource::Wrong {
            problem: format!("zone {id}: {problem}"),
            journal: false,
        };
        if !self.row_fits(target) {
            return Err(wrong(
                "the row of its serial is not the one that the change starts from",
            ));
        }
        if !matches!(target.row, TargetRow::Signed(_)) {
            return Ok(());
        }
        if let Some(live) = self.live.as_ref().filter(|_| self.serves_a_set()) {
            let published = live.snapshot();
            let zone = shared(&published, &id);
            let known = match self.unsettled().of(&id) {
                Some(Open::Keys(work)) if work.command == *command => {
                    zone.and_then(|zone| work.digest_of(zone))
                }
                _ => None,
            };
            let here = |zone: &Zone| {
                hooks::digested();
                zone.source_digest()
            };
            let source = match (known, zone) {
                (Some(digest), _) => Some(digest),
                // Its records are in no memory, so their absence says nothing.
                (None, Some(zone)) if zone.explicit_stop().is_some() => {
                    Some(here(&self.source_again(&id)?.zone))
                }
                (None, zone) => zone.map(|zone| here(zone)),
            };
            if source.map(|digest| digest.octets()) != target.source {
                return Err(wrong("its records are not the ones of the change"));
            }
        }
        match self.version_there(command, target, (&id, &apex)) {
            Ok(true) => Ok(()),
            Ok(false) => Err(wrong("its signed version is not there")),
            Err(problem) => Err(NoSource::Unknown(problem)),
        }
    }
}
