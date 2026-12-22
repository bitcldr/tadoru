//! The walk over every name that a browse shows, with the state of each type and no record.

use super::*;
use tadoru_core::cached::{Held, HeldState, HeldType};

/// What a walk hands each name to: the name, the route whose part of the cache holds it, and what is
/// held. A name that two parts hold comes once for each.
pub type Visit<'v> = dyn FnMut(&Name<'static>, &PartRoute<'static>, Held) + 'v;

impl NameEntry {
    /// What a browse shows of this name ([`NameEntry::surveyed`]), as one state for each type. The
    /// rules are the same: a value is live, or stale inside the stale window, and a failure is said
    /// only while it lives and where no value of its type is shown.
    pub(crate) fn held(&self, now: Instant, window: Duration) -> Held {
        let state = |entry: &Cached| match entry.is_live(now) {
            true => Some(HeldState::Live),
            false => entry.within(now, window).then_some(HeldState::Stale),
        };
        let mut types: Vec<HeldType> = self
            .types
            .iter()
            .filter(|(_, entry)| {
                matches!(
                    entry.value,
                    Value::Positive(_) | Value::NoRecordsOfThisType(_)
                )
            })
            .filter_map(|(rtype, entry)| {
                Some(HeldType {
                    rtype: *rtype,
                    state: state(entry)?,
                })
            })
            .collect();
        for (rtype, entry) in &self.failures {
            if entry.is_live(now) && !types.iter().any(|held| held.rtype == *rtype) {
                types.push(HeldType {
                    rtype: *rtype,
                    state: HeldState::Failed,
                });
            }
        }
        types.sort_by_key(|held| held.rtype.value());
        Held {
            types,
            does_not_exist: self
                .denial
                .as_ref()
                .filter(|entry| matches!(entry.value, Value::NameDoesNotExist(_)))
                .and_then(state),
        }
    }
}

impl Cache {
    /// Hand `visit` each name in the class IN of the parts of `shown` that holds something a browse
    /// shows at `now`.
    ///
    /// It touches nothing, so a list does not make a name look used. Each shard is read under its
    /// lock in turn, and `visit` runs under that lock, so it does no more than keep what it needs.
    pub fn each_held(&self, shown: &Shown, now: Instant, visit: &mut Visit<'_>) {
        let window = self.stale_limits().span();
        for shard in &self.shards {
            for (key, entry) in reading(shard).entries() {
                if key.class != Class::IN || !shown.holds(key) {
                    continue;
                }
                let held = entry.held(now, window);
                if !held.is_empty() {
                    visit(&key.name, &key.route, held);
                }
            }
        }
    }
}
