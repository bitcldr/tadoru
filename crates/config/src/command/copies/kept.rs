//! The copies that a revision keeps. A revision that keeps a secondary at the same apex keeps the
//! copy of the book: the zone that the set in force publishes at the id goes over to the new set,
//! as the zone of a journal goes over, with the values of the `zone.toml` of the new revision, such
//! as `query_from` and `notify`. Its `CopyDeadline` stays. A zone that serves its copy serves it
//! on, and the set takes the zone of the copy by its `Arc`. A zone stopped with its copy, such as
//! one `expired` or `witness-behind`, stays stopped with its reason. A revision that adds a
//! secondary reads no copy, and one that takes a secondary away leaves its copy to the book,
//! which drops it once the revision is published.

use std::sync::Arc;

use zone::copy::Copy;
use zone::{Origin, Zone, ZoneId};

use super::{HeldCopy, served_zone};
use crate::command::Locked;

/// The copies that the check of a revision puts into its set, and the copies of the book that take
/// other values of `zone.toml`, which the book takes once the revision is published.
#[derive(Debug, Default, Clone)]
pub(in crate::command) struct KeptCopies {
    zones: Vec<Arc<Zone>>,
    renewed: Vec<(ZoneId, HeldCopy)>,
}

impl KeptCopies {
    /// The zone of each copy that the set takes: the zone of the copy where it serves, and the zone
    /// stopped with its reason, which holds its name alone, where it is stopped.
    pub(in crate::command) fn zones(&self) -> Vec<Arc<Zone>> {
        self.zones.iter().map(Arc::clone).collect()
    }
}

impl Locked<'_> {
    /// The copies of the book that `unserved`, a revision whose set is checked, keeps, as the
    /// module documentation says. A copy whose secondary the revision no longer holds, or holds
    /// at another apex, is left out.
    pub(in crate::command) fn kept_copies(&self, unserved: &settings::Unserved) -> KeptCopies {
        let published = self.live.as_ref().map(|live| live.snapshot());
        let mut kept = KeptCopies::default();
        let mut ids: Vec<&ZoneId> = unserved.secondaries.iter().collect();
        ids.sort();
        for id in ids {
            // A fresh member of a sync of a catalog zone takes no copy, the one at its id included.
            if self.fresh_in_sync(id) {
                continue;
            }
            let Some(held) = self.zone_book().held_copy(id) else {
                continue;
            };
            let Some(new) = unserved
                .zones
                .iter()
                .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
                .filter(|new| {
                    new.apex()
                        .wire()
                        .eq_ignore_ascii_case(held.copy.zone().apex().wire())
                })
            else {
                continue;
            };
            let stopped = published
                .as_deref()
                .and_then(|published| served_zone(published, id))
                .filter(|before| before.held_soa().is_some() && before.stopped().is_some());
            if let Some(before) = stopped {
                // A stopped zone holds no record, so its own copy costs little.
                let zone = Zone::clone(before)
                    .with_policy(new.policy().cloned())
                    .with_enabled(new.enabled())
                    .with_overrides(new.overrides().clone());
                kept.zones.push(Arc::new(zone));
                continue;
            }
            let copy = Copy::clone(&held.copy).with_values_of(new);
            kept.zones.push(Arc::clone(copy.shared_zone()));
            if !Arc::ptr_eq(copy.shared_zone(), held.copy.shared_zone()) {
                kept.renewed
                    .push((id.clone(), held.with_copy(Arc::new(copy))));
            }
        }
        kept
    }

    /// Hold each copy of `kept` that took other values in the book, once the revision that
    /// checked them is published, so the set and the book hold one zone.
    pub(in crate::command) fn keep_renewed(&self, kept: &KeptCopies) {
        for (id, held) in &kept.renewed {
            self.zone_book().keep_copy(id, held.clone());
        }
    }
}
