//! The zones of this server below a signed zone, where the signed zone does not fit them.
//!
//! A signed zone proves which names it has. This server answers a name from the zone below, whatever
//! the zone above says of it. So where the zone above has no NS records for the zone below, its
//! proof says that no such name is there, and a resolver that validates refuses each answer of the
//! zone below, signed or not. A DS record there promises a signature of the zone below.

use std::path::{Path, PathBuf};

use zone::{Origin, Zone, ZoneId, Zones};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// Why a resolver that validates can refuse the zone below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misfit {
    /// The zone above has no NS records there.
    NoDelegation,
    /// The zone above has a DS record there, and this server does not sign the zone below.
    Unsigned,
    /// The same, for the copy of a secondary. Its primary can sign it, and the copy changes with no
    /// save, so nothing here says whether it does.
    Copy,
}

/// A zone below a signed one that the signed one does not fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BelowSigned {
    pub zone: ZoneId,
    pub above: ZoneId,
    pub misfit: Misfit,
    /// The apex of each of the two, in the order of the ids.
    names: [dns_proto::Name<'static>; 2],
}

impl BelowSigned {
    pub fn apex(&self) -> &dns_proto::Name<'static> {
        &self.names[0]
    }

    /// The apex of the zone above.
    pub fn above_apex(&self) -> &dns_proto::Name<'static> {
        &self.names[1]
    }
}

impl std::fmt::Display for BelowSigned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { zone, above, .. } = self;
        let [name, over] = &self.names;
        write!(
            f,
            "zone {zone} at {name} is below the signed zone {above} at {over}, "
        )?;
        match self.misfit {
            Misfit::NoDelegation => write!(
                f,
                "which has no NS records for {name}. A resolver that validates refuses each answer of \
                 zone {zone}. Add the NS records of {name} to zone {above}"
            ),
            Misfit::Unsigned => write!(
                f,
                "which has a DS record for {name}, and zone {zone} is not signed. A resolver that \
                 validates refuses each answer of it. Remove the DS record from zone {above}, or sign \
                 zone {zone}"
            ),
            Misfit::Copy => write!(
                f,
                "which has a DS record for {name}. A resolver that validates refuses zone {zone} if its \
                 primary does not sign it with a key of that DS record"
            ),
        }
    }
}

/// Whether the `zone.toml` of `zone` asks for a signature.
pub fn has_policy(zone: &Zone) -> bool {
    zone.overrides().signing().is_some()
}

/// Each zone of `zones` below a signed one that does not fit it, in the order of the set. `is_signed`
/// says which zone counts as a signed one.
///
/// The nearest zone above a zone is the one that counts, because each other one above has that zone
/// to answer for. A zone that is turned off answers nothing, so it is on neither side. A signed zone
/// that is stopped has no records in the set, so nothing here says which NS records it has, and no
/// zone is given for it.
pub fn below_signed(zones: &Zones, is_signed: impl Fn(&Zone) -> bool) -> Vec<BelowSigned> {
    let own = || {
        let zones = zones.iter();
        zones.filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
    };
    if !own().any(&is_signed) {
        return Vec::new();
    }
    let misfit = |zone: &Zone, above: &Zone| {
        let Some(cut) = above.cut_at(zone.apex()) else {
            // Below another cut, the names are of a zone that this server does not have.
            let is_apart = above.cut_at_or_above(zone.apex()).is_some();
            return (!is_apart).then_some(Misfit::NoDelegation);
        };
        if cut.ds().is_empty() || is_signed(zone) {
            return None;
        }
        Some(match zone.overrides().notifiers() {
            Some(_) => Misfit::Copy,
            None => Misfit::Unsigned,
        })
    };
    own()
        .filter_map(|zone| {
            let above = zones.covering_in(&zone.apex().parent()?, Origin::Operator)?;
            let knows = above.explicit_stop().is_none() && is_signed(above);
            let misfit = knows.then(|| misfit(zone, above))??;
            Some(BelowSigned {
                zone: zone.id().clone(),
                above: above.id().clone(),
                misfit,
                names: [zone.apex().clone(), above.apex().clone()],
            })
        })
        .collect()
}

/// Each of [`below_signed`] by the policies of `zones`, with the file of the zone below.
pub fn warnings(zones: &Zones) -> Vec<(PathBuf, BelowSigned)> {
    let found = below_signed(zones, has_policy);
    let file = |zone: &ZoneId| {
        Path::new(crate::zones::DIR)
            .join(zone.as_str())
            .join(crate::zones::META)
    };
    found
        .into_iter()
        .map(|one| (file(&one.zone), one))
        .collect()
}
