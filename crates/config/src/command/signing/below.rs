//! A zone of this server below a signed one, which the signed one has to fit.
//!
//! A resolver that validates asks the signed zone whether the name of the zone below is there. So a
//! change that takes the NS records there away, or adds a DS record that nobody signs for, breaks
//! each answer of the zone below for it.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::{Component, Path};

use dns_proto::Name;
use settings::below_signed::{self, BelowSigned, Misfit};
use settings::error::ConfigError;
use tadoru_core::Revision;
use zone::{Origin, Zone, ZoneId, Zones};

use super::guard::{Before, Kind, Protected, hooks, meta_of};
use super::leave::Leaving;
use crate::command::{CommandError, Locked};
use crate::generation::{ConfigGeneration, FileSet, digest_of};

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// Whether `name` is below `above`, and not the same name.
fn is_below(name: &Name<'_>, above: &Name<'_>) -> bool {
    name.is_subdomain_of(above) && !above.is_subdomain_of(name)
}

/// Each zone with a file that `parent` and `files` do not both have with the same octets. It reads each
/// file of a zone one time.
fn changed_zones(parent: &ConfigGeneration, files: &FileSet) -> BTreeSet<ZoneId> {
    hooks::zones_compared();
    let zone_of = |path: &Path| {
        let mut parts = path.strip_prefix(crate::ZONES_DIR).ok()?.components();
        match parts.next()? {
            Component::Normal(id) => ZoneId::new(id.to_str()?).ok(),
            _ => None,
        }
    };
    let mut changed = BTreeSet::new();
    let mut recorded = BTreeSet::new();
    for entry in &parent.manifest {
        recorded.insert(entry.path.as_path());
        let is_same = files
            .get(&entry.path)
            .is_some_and(|(octets, _)| digest_of(octets) == entry.digest);
        if !is_same {
            changed.extend(zone_of(&entry.path));
        }
    }
    let new = files
        .keys()
        .filter(|path| !recorded.contains(path.as_path()));
    changed.extend(new.filter_map(|path| zone_of(path)));
    changed
}

impl Locked<'_> {
    /// Refuse a generation of `zones` that brings a zone below a signed one which does not fit it. The
    /// set served now says which such pairs were there already, and one of them refuses nothing.
    /// Where that set does not say it, the files of the generation before do.
    ///
    /// `zones` is the set after the replay, because an update can write the NS records there. A held
    /// zone counts as a signed one. A start and an adoption only warn, and so does the sync of a
    /// catalog zone, because a refusal there holds back each other member. So they never ask this.
    ///
    /// # Errors
    ///
    /// The first such pair, at the `zone.toml` of the zone above.
    pub(in crate::command) fn refuse_below_signed(
        &self,
        (zones, protected, leaves): (&Zones, &Protected, &[Leaving<'_>]),
        (current, parent, files): (Option<Revision>, Option<&ConfigGeneration>, &FileSet),
    ) -> Result<(), CommandError> {
        // A name that leaves is no signed one after the change.
        let leaves = |zone: &Zone| leaves.iter().any(|one| one.apex() == zone.apex());
        let is_signed = |zone: &Zone| {
            below_signed::has_policy(zone) || (protected.protects(zone.apex()) && !leaves(zone))
        };
        // Its primary can sign a copy, which changes with no save, so that one gets a warning.
        let pairs = |zones: &Zones| {
            let mut pairs = below_signed::below_signed(zones, is_signed);
            pairs.retain(|pair| pair.misfit != Misfit::Copy);
            pairs
        };
        let found = pairs(zones);
        if found.is_empty() {
            return Ok(());
        }
        let live = self.live.as_ref().map(|live| live.snapshot());
        let live = live.filter(|live| Some(live.revision) == current);
        let before = live.as_ref().map(|live| pairs(&live.zones));
        // One save can have many old pairs, and each one asks the same files.
        let changed = OnceCell::new();
        let is_old = |pair: &BelowSigned| {
            // A zone that is stopped has no records, and a name that is only withheld has none too, so
            // neither says which records the zone above has.
            let above = live
                .as_ref()
                .zip(pair.apex().parent())
                .and_then(|(live, over)| live.zones.covering_in(&over, Origin::Operator))
                .filter(|above| *above.id() == pair.above && above.explicit_stop().is_none());
            match (above, &before) {
                (Some(_), Some(before)) => before.contains(pair),
                _ => parent.is_some_and(|parent| {
                    let changed = changed.get_or_init(|| changed_zones(parent, files));
                    self.was_there(pair, (parent, changed), protected)
                }),
            }
        };
        match found.into_iter().find(|pair| !is_old(pair)) {
            None => Ok(()),
            Some(pair) => Err(CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path.join(meta_of(&pair.above)),
                "signing",
                format!("does not fit a zone below it: {pair}"),
            ))),
        }
    }

    /// Whether the generation `parent` had `pair` already, as its files say: both zones are as they were,
    /// and no zone that was between the two is one of `changed`. A zone between them answers for
    /// the one below, so where it goes, the pair is a new one.
    fn was_there(
        &self,
        pair: &BelowSigned,
        (parent, changed): (&ConfigGeneration, &BTreeSet<ZoneId>),
        protected: &Protected,
    ) -> bool {
        let was_between = |id: &ZoneId| match self.named_before(id, parent, protected) {
            Before::None => false,
            Before::Named(named, _) => {
                named.enabled
                    && named.kind != Kind::NoRecords
                    && is_below(&named.apex, pair.above_apex())
                    && is_below(pair.apex(), &named.apex)
            }
            Before::Unknown => true,
        };
        !changed.contains(&pair.zone)
            && !changed.contains(&pair.above)
            && !changed.iter().any(was_between)
    }
}
