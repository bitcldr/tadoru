//! The end of the signing of a zone whose journal holds other transactions than the change made for it.
//! The change goes on after them, so nothing that another writer wrote is taken away.

use state::{SignedFact, SigningDecision, SigningTarget, StoreError, TargetRow};
use tadoru_core::{CommandId, UnixSeconds};

use super::{NoSource, Side, owed, zone_of};
use crate::command::Locked;
use crate::command::journal::updates::ZoneRecord;
use crate::command::signing::source::{How, Records};

/// Each target that a turn left, by its apex, with the reason.
type Left = Vec<(Vec<u8>, String)>;

/// What the turn over the owed targets gave.
#[derive(Default)]
pub(super) struct After {
    /// The store can have another decision now.
    pub(super) is_changed: bool,
    /// The change cannot go on after its journal as that stands, so a person ends it.
    pub(super) by_hand: Left,
    /// It did not work now, or nothing says whether it did. What the store shows of such a target can
    /// go with a power cut, so nothing is appended for it in the same walk.
    pub(super) later: Left,
}

impl After {
    /// Why a target at `apex` is in `left`.
    pub(super) fn why<'a>(left: &'a Left, apex: &[u8]) -> Option<&'a str> {
        let own = left.iter().find(|(other, _)| other == apex);
        own.map(|(_, why)| why.as_str())
    }
}

/// Why one target does not go on.
enum Stays {
    ByHand(String),
    Later(String),
}

impl From<NoSource> for Stays {
    fn from(why: NoSource) -> Self {
        match why {
            NoSource::Wrong { problem, .. } => Self::ByHand(problem),
            NoSource::Unknown(problem) => Self::Later(problem),
        }
    }
}

impl From<StoreError> for Stays {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::SigningConflict { .. } => Self::ByHand(error.to_string()),
            _ => Self::Later(error.to_string()),
        }
    }
}

impl Locked<'_> {
    /// Bring each owed target of `decision` that ends the signing of a zone behind the transactions
    /// that its journal holds now, where they are others than those of the target. Each one gets one try
    /// for each walk, and what is not taken stays as it is.
    pub(super) fn goes_after_others(
        &self,
        (command, decision): (&CommandId, &SigningDecision),
        side: &Side,
        now: UnixSeconds,
    ) -> After {
        let ends = |target: &&SigningTarget| {
            target.fact == SignedFact::End && matches!(target.row, TargetRow::Unsigned(_))
        };
        let mut after = After::default();
        for target in owed(decision).filter(ends) {
            match self.goes_after((command, decision), target, side, now) {
                Ok(is_new) => after.is_changed |= is_new,
                Err(Stays::ByHand(why)) => after.by_hand.push((target.apex.clone(), why)),
                Err(Stays::Later(why)) => after.later.push((target.apex.clone(), why)),
            }
        }
        after
    }

    /// The journal has to stand by itself, because no mark of the revision changes and the next start
    /// reads it by the same marks. The store takes the new end first. The append comes after that, so a
    /// stop between the two leaves a change that fits its journal.
    fn goes_after(
        &self,
        (command, decision): (&CommandId, &SigningDecision),
        target: &SigningTarget,
        side: &Side,
        now: UnixSeconds,
    ) -> Result<bool, Stays> {
        let (id, _) = zone_of(target).map_err(|why| Stays::Later(why.to_owned()))?;
        let revision = side.generation.revision;
        let recorded = (ZoneRecord::in_generation(&side.generation, &id), revision);
        // The transactions alone are compared here. What else is wrong, the proof of the target says.
        super::super::run::hooks::read("others");
        let proven = self.target_source(target, (&id, Records::Judged(None)), recorded, How::Prove);
        super::super::run::hooks::read("compared");
        let is_other = match proven {
            Ok(()) => false,
            Err(NoSource::Wrong { journal, .. }) => journal,
            // A later read of this pass can work, and nothing was compared then.
            Err(NoSource::Unknown(why)) => return Err(Stays::Later(format!("zone {id}: {why}"))),
        };
        if !is_other || !self.row_fits(target) {
            return Ok(false);
        }
        let Some(files) = side.at_files.iter().find(|zone| *zone.id() == id) else {
            let changed = "its journal changed after the save judged it";
            return Err(Stays::Later(format!("zone {id}: {changed}")));
        };
        let there = self.source_there(files, recorded)?;
        let scheme = side.served.server.zone_defaults().serial();
        let new = self.unsigned_after(command, (&there.0, there.1), scheme, now.value());
        let new = new.map_err(Stays::ByHand)?;
        self.twice(Some(revision), now, &decision.targets, |store, basis| {
            hooks::takes_the_end(store);
            store.change_frames(command, &target.apex, new.clone(), basis, now)
        })?;
        tracing::warn!(
            zone = id.as_str(),
            serial = new.row.serial.value(),
            "the journal of a zone took the transactions of another writer while its signing ended, so \
             the change goes on after them"
        );
        Ok(true)
    }
}

#[cfg(all(test, debug_assertions))]
pub(in crate::command::signing) mod hooks {
    use std::cell::RefCell;

    use state::SerialWitness;

    /// How the write of a new end fails.
    pub(in crate::command::signing) enum Fails {
        Whole,
        AfterCommit,
    }

    type Call = Box<dyn FnMut() -> Fails>;

    thread_local! {
        static TAKES: RefCell<Option<Call>> = const { RefCell::new(None) };
    }

    /// Call `f` right before each write of a new end on this thread, or nothing.
    pub(in crate::command::signing) fn at_each_end(f: Option<Call>) {
        TAKES.set(f);
    }

    pub(super) fn takes_the_end(store: &SerialWitness) {
        TAKES.with_borrow_mut(|f| match f.as_mut().map(|f| f()) {
            Some(Fails::Whole) => store.fail_next_write(),
            Some(Fails::AfterCommit) => store.fail_next_write_after_commit(),
            None => {}
        });
    }
}

/// The body of the hook in a build that has no such test.
#[cfg(not(all(test, debug_assertions)))]
mod hooks {
    #[inline(always)]
    pub(super) fn takes_the_end(_: &state::SerialWitness) {}
}
