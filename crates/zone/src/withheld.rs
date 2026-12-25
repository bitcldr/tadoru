//! The names that a set withholds with no zone of its own there.
//!
//! A zone that this server signed can leave the configuration while the servers above still hold
//! its DS record. A wider zone of the set, a forward or a stub then answers for its names with no
//! signature, and each validator reads that as an attack. So a set can withhold a name: a zone
//! with no record, stopped with a reason, stands in the index alone. Each lookup of the set runs
//! through the index, so every name at and below it gets SERVFAIL. [`Zones::iter`] does not give
//! the zone, so no list, no count and no writer sees a zone that nobody made.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use dns_proto::{IpNet, Name};

use crate::{Overrides, Zone, ZoneError, ZoneId, Zones};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The id that each such zone answers with in a log line. No zone of an operator can have it,
/// because [`ZoneId::new`] takes no such character, so no caller finds another zone by it.
const ID: &str = "(withheld)";

/// The clients that may ask such a zone: every one. A client that the `query_from` of a zone leaves
/// out goes on to the forward or the built-in zone at the name, which must not answer here.
fn everybody() -> Vec<IpNet> {
    [
        IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The key of `apex` in the index of a set: its octets in lower case.
pub(crate) fn index_key(apex: &Name<'_>) -> Vec<u8> {
    let mut key = Vec::with_capacity(apex.wire_len());
    key.extend_from_slice(apex.wire());
    key.make_ascii_lowercase();
    key
}

impl Zones {
    /// This set with each of `names` withheld with its reason, in place of the names that it
    /// withheld before. A zone of an operator that is on wins at its own apex, because a caller
    /// stops that one itself ([`Zones::with_stopped`]). A zone that is off and a zone that this
    /// build serves itself do not win. Each set that derives from this one withholds the same
    /// names. No rule of a set runs again, because such a zone holds no record. The name gives no
    /// answer to any client, whatever the `query_from` of `[zones]` says.
    #[must_use]
    pub fn with_withheld(&self, names: &[(Name<'static>, Arc<str>)]) -> Self {
        let mut set = self.clone();
        set.withhold(
            names
                .iter()
                .map(|(apex, reason)| {
                    let zone = Zone::unloaded(ZoneId(String::from(ID)), apex.clone())
                        .with_overrides(Overrides::new(None, None, Some(everybody())));
                    Arc::new(zone.stopped_from(Arc::clone(reason)))
                })
                .collect(),
        );
        set
    }

    /// The names that the set withholds, each with its reason.
    pub fn withheld(&self) -> impl ExactSizeIterator<Item = (&Name<'static>, &str)> {
        self.withheld
            .iter()
            .map(|zone| (zone.apex(), zone.explicit_stop().unwrap_or_default()))
    }

    /// Each name of [`Zones::withheld`] at which no zone of an operator that is on stands, with its
    /// reason. No list of the zones names it, so its reason is shown from here.
    pub fn withheld_alone(&self) -> impl Iterator<Item = (&Name<'static>, &str)> {
        self.withheld()
            .zip(&self.withheld)
            .filter(|((apex, _), zone)| {
                let stands = self.at_key(&index_key(apex));
                stands.is_some_and(|held| Arc::ptr_eq(held, zone))
            })
            .map(|(name, _)| name)
    }

    /// Whether the set withholds `apex`, also where a zone of an operator stands there. Such a zone
    /// can be stopped for another reason, so its own stop does not say it.
    pub fn withholds(&self, apex: &Name<'_>) -> bool {
        self.withheld.iter().any(|zone| zone.apex() == apex)
    }

    /// This set with no name withheld, for a check of the configuration. A person did not write such
    /// a name, so no file is wrong because of it.
    pub fn as_configured(&self) -> Cow<'_, Self> {
        match self.withheld.is_empty() {
            true => Cow::Borrowed(self),
            false => Cow::Owned(self.with_withheld(&[])),
        }
    }

    /// The set of the zones `held` of an operator, which serves, reserves and withholds what this
    /// one does. Each set that derives from another by its zones is built here.
    pub(crate) fn derived(&self, held: Vec<Arc<Zone>>) -> Result<Self, ZoneError> {
        let mut set = Self::from_shared(held, self.served, &self.reserve)?;
        set.withhold(self.withheld.clone());
        Ok(set)
    }

    /// Withhold the names of `zones`, and give each name withheld before back to the zone of the
    /// set there.
    pub(crate) fn withhold(&mut self, zones: Vec<Arc<Zone>>) {
        if self.withheld.is_empty() && zones.is_empty() {
            return;
        }
        self.withheld = zones;
        self.by_apex = self.index();
    }

    /// The index of the set. A place past the last zone is a place in the names withheld.
    fn index(&self) -> HashMap<Vec<u8>, usize> {
        let mut by_apex = Self::index_of(&self.zones);
        for (at, zone) in self.withheld.iter().enumerate() {
            let place = by_apex.entry(index_key(&zone.apex)).or_insert(usize::MAX);
            let wins = self
                .zones
                .get(*place)
                .is_some_and(|held| held.origin == crate::Origin::Operator);
            if !wins {
                *place = self.zones.len() + at;
            }
        }
        by_apex
    }

    /// The zone that the index holds at `key`, the octets of an apex in lower case.
    pub(crate) fn at_key(&self, key: &[u8]) -> Option<&Arc<Zone>> {
        let at = *self.by_apex.get(key)?;
        self.zones
            .get(at)
            .or_else(|| self.withheld.get(at.checked_sub(self.zones.len())?))
    }
}
