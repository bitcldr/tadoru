//! The search over every cached name, and what the cache holds at each name of a list.

use crate::DnsService;
use crate::policy::Policy;
use dns_proto::{Name, RecordType};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::time::Instant;
use tadoru_core::cached::{
    BelowNames, Found, Held, HeldCounts, HeldName, HeldState, HeldType, Search, Trouble,
};
use tadoru_core::{PartRoute, Partition};

impl DnsService {
    /// The cached names that `search` finds: one page of them, with the types of each and their
    /// states, and the counts over all of them.
    ///
    /// It finds the names that a browse counts below the root: those of the answer cache, of the
    /// tailored answers and of the zone cuts of every walk. With `store_names` off it reads nothing.
    /// It reads the stores and changes nothing.
    pub fn cached_names(&self, search: &Search, now: Instant) -> Found {
        let policy = self.inner.policy.load();
        if !policy.settings.privacy.store_names {
            return Found {
                names_hidden: true,
                ..Found::default()
            };
        }
        let parts = parts_of(&policy);
        let mut buffer = String::new();
        let mut found = self.held_names(&policy, &parts, now, &mut |name, _| {
            search.text.matches(name, &mut buffer)
        });
        for name in self.names_beside(&policy, &parts, now).names() {
            if search.text.matches(name, &mut buffer) && !found.contains_key(name) {
                found.insert(name.clone(), Held::default());
            }
        }
        let mut counts = HeldCounts::default();
        for held in found.values() {
            counts.add(held);
        }
        let state = search.state.map(Trouble::state);
        found.retain(|_, held| state.is_none_or(|state| held.has(state)));
        let total = found.len();
        if let Some(after) = search.after() {
            found.retain(|name, _| name.canonical_cmp(after) == Ordering::Greater);
        }
        let mut names: Vec<HeldName> = found
            .into_iter()
            .map(|(name, held)| HeldName { name, held })
            .collect();
        let in_order = |one: &HeldName, other: &HeldName| one.name.canonical_cmp(&other.name);
        let more = names.len() > search.limit();
        if more {
            // The names of the page first, so the sort reads one page and not every name found.
            names.select_nth_unstable_by(search.limit(), in_order);
            names.truncate(search.limit());
        }
        names.sort_unstable_by(in_order);
        Found {
            more: names.last().filter(|_| more).map(|held| held.name.clone()),
            names,
            total,
            counts,
            names_hidden: false,
        }
    }

    /// What the answer cache holds at each name that `keep` keeps, as a query of the name reads it.
    ///
    /// A type is read in the part of the cache of its route, as [`DnsService::survey`] reads the
    /// entries of one name: DS in the part of the route of a DS question, and every other type in
    /// the part of the route of the name. What another part holds, no query reads, so it is left
    /// out. `keep` runs under the lock of a shard, before the route of the name is known, so it can
    /// get a name that is left out afterwards.
    pub(crate) fn held_names(
        &self,
        policy: &Policy,
        parts: &[Partition<'_>],
        now: Instant,
        keep: &mut dyn FnMut(&Name<'static>, &Held) -> bool,
    ) -> HashMap<Name<'static>, Held> {
        let mut kept: Vec<(Name<'static>, PartRoute<'static>, Held)> = Vec::new();
        let shown = cache::Shown::new(parts);
        self.inner
            .cache
            .each_held(&shown, now, &mut |name, route, held| {
                if keep(name, &held) {
                    kept.push((name.clone(), route.clone(), held));
                }
            });
        // With the shared part alone, every name is of the one route.
        let routed = parts.len() > 1;
        let clock = crate::stop::Clock::new();
        let mut names: HashMap<Name<'static>, Held> = HashMap::with_capacity(kept.len());
        for (name, route, held) in kept {
            let read = match routed {
                false => held,
                true => {
                    let own = policy.part_of(&name, RecordType::A, &clock).route == route;
                    let ds = policy.part_of(&name, RecordType::DS, &clock).route == route;
                    read_in(held, own, ds)
                }
            };
            if read.is_empty() {
                continue;
            }
            match names.get_mut(&name) {
                None => {
                    names.insert(name, read);
                }
                Some(joined) => {
                    joined.types.extend(read.types);
                    joined.types.sort_by_key(|held| held.rtype.value());
                    joined.does_not_exist = joined.does_not_exist.or(read.does_not_exist);
                }
            }
        }
        names
    }

    /// Every name that the tailored answers and the zone cuts hold, the stores beside the answer
    /// cache that a browse counts.
    fn names_beside(&self, policy: &Policy, parts: &[Partition<'_>], now: Instant) -> BelowNames {
        let mut names = BelowNames::new();
        let root = Name::root();
        let shared = Partition::from(policy.cache_generation);
        self.inner
            .scoped
            .survey(&root, &shared, parts, now, Some(&mut names));
        for store in policy.delegation_stores() {
            store.survey(&root, now, Some(&mut names));
        }
        names
    }
}

/// The parts of the cache that a browse shows: the shared part, and the part of each stub and of
/// each forward at its trust epoch.
pub(crate) fn parts_of(policy: &Policy) -> Vec<Partition<'_>> {
    let generation = policy.cache_generation;
    std::iter::once(generation.into())
        .chain(policy.stubs.iter().map(|stub| stub.partition(generation)))
        .chain(policy.forward_parts())
        .collect()
}

/// What queries read of `held` in its part of the cache: every type but DS where the part is that
/// of the route of the name (`own`), and DS where it is that of the route of a DS question (`ds`).
/// Where it is that of the DS question alone, a denial of the whole name answers DS alone, so it is
/// said as the state of DS.
fn read_in(held: Held, own: bool, ds: bool) -> Held {
    let mut types: Vec<HeldType> = held
        .types
        .into_iter()
        .filter(|held| match held.rtype {
            RecordType::DS => ds,
            _ => own,
        })
        .collect();
    let denied: Option<HeldState> = held.does_not_exist;
    if ds
        && !own
        && types.is_empty()
        && let Some(state) = denied
    {
        types.push(HeldType {
            rtype: RecordType::DS,
            state,
        });
    }
    Held {
        types,
        does_not_exist: denied.filter(|_| own),
    }
}
