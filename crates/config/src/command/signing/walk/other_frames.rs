//! The end of the signing of a zone whose journal holds other transactions than the change made for it.
//! The change goes on after them, so nothing that another writer wrote is taken away.

use state::{SignedFact, SigningDecision, SigningTarget, TargetRow};
use tadoru_core::{CommandId, UnixSeconds};

use super::{NoSource, Side, Waits, owed, waits, zone_of};
use crate::command::Locked;
use crate::command::journal::updates::ZoneRecord;
use crate::command::signing::source::{How, Records};

impl Locked<'_> {
    /// Bring each owed target of `decision` that ends the signing of a zone behind the transactions
    /// that its journal holds now, where they are others than those of the target. Each one gets one try
    /// for each walk, and what is not taken stays as it is. It says whether the store can have another
    /// decision now, and gives the apex of each target that is not taken, with the reason.
    pub(super) fn goes_after_others(
        &self,
        (command, decision): (&CommandId, &SigningDecision),
        side: &Side,
        now: UnixSeconds,
    ) -> (bool, Vec<(Vec<u8>, String)>) {
        let ends = |target: &&SigningTarget| {
            target.fact == SignedFact::End && matches!(target.row, TargetRow::Unsigned(_))
        };
        let (mut is_changed, mut not_taken) = (false, Vec::new());
        for target in owed(decision).filter(ends) {
            match self.goes_after((command, decision), target, side, now) {
                Ok(is_new) => is_changed |= is_new,
                Err(Waits(why)) => {
                    // A write with no known end can be on the disk.
                    is_changed = true;
                    not_taken.push((target.apex.clone(), why));
                }
            }
        }
        (is_changed, not_taken)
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
    ) -> Result<bool, Waits> {
        let (id, _) = zone_of(target).map_err(|why| Waits(why.to_owned()))?;
        let revision = side.generation.revision;
        let recorded = (ZoneRecord::in_generation(&side.generation, &id), revision);
        // The transactions alone are compared here. What else is wrong, the proof of the target says.
        let proven = self.target_source(target, (&id, Records::Judged(None)), recorded, How::Prove);
        if !matches!(proven, Err(NoSource::Wrong { journal: true, .. })) || !self.row_fits(target) {
            return Ok(false);
        }
        let Some(files) = side.at_files.iter().find(|zone| *zone.id() == id) else {
            return waits("its journal changed after the save judged it");
        };
        let there = self.source_there(files, recorded)?;
        let scheme = side.served.server.zone_defaults().serial();
        let new = self.unsigned_after(command, (&there.0, there.1), scheme, now.value());
        let new = new.map_err(Waits)?;
        self.twice(Some(revision), now, &decision.targets, |store, basis| {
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
