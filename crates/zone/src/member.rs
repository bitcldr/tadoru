//! The member keys of the `zone.toml` of a primary zone and the `query_from` that its file
//! writes, which a read of the zone shows.

use dns_proto::heap_block;

use crate::footprint::{items, sum};
use crate::{Overrides, ZoneId};

/// The member keys of the `zone.toml` of a primary zone, as `config` checked them: the keys that
/// name a catalog zone of this server. Only a zone whose file writes `catalog` has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    catalog: ZoneId,
    groups: Option<Vec<String>>,
    leaving: Option<ZoneId>,
    epoch: Option<u16>,
}

impl Member {
    /// The keys, each `None` where the file writes none of it. `catalog` is the id of the catalog
    /// zone that lists the zone.
    #[must_use]
    pub fn new(
        catalog: ZoneId,
        groups: Option<Vec<String>>,
        leaving: Option<ZoneId>,
        epoch: Option<u16>,
    ) -> Self {
        Self {
            catalog,
            groups,
            leaving,
            epoch,
        }
    }

    /// The heap that the keys hold, for the footprint of the zone.
    pub(crate) fn heap_bound(&self) -> usize {
        let id = |id: &ZoneId| heap_block(id.0.capacity());
        sum([
            id(&self.catalog),
            self.leaving.as_ref().map_or(0, id),
            self.groups.as_ref().map_or(0, |groups| {
                items::<String>(groups.capacity())
                    + sum(groups.iter().map(|group| heap_block(group.capacity())))
            }),
        ])
    }

    /// `catalog`: the id of the catalog zone that lists the zone.
    pub fn catalog(&self) -> &ZoneId {
        &self.catalog
    }

    /// `catalog_groups`, as the file writes them, or `None` where the file writes none.
    pub fn groups(&self) -> Option<&[String]> {
        self.groups.as_deref()
    }

    /// `catalog_leaving`, or `None` where the file writes none.
    pub fn leaving(&self) -> Option<&ZoneId> {
        self.leaving.as_ref()
    }

    /// `catalog_epoch`, or `None` where the file writes none.
    pub fn epoch(&self) -> Option<u16> {
        self.epoch
    }
}

impl Overrides {
    /// These values with `query_from` marked as the default of a catalog zone, which its
    /// `zone.toml` does not write.
    #[must_use]
    pub fn with_default_query_from(self) -> Self {
        Self {
            query_from_default: true,
            ..self
        }
    }

    /// The `query_from` that the `zone.toml` of the zone writes, `None` where it writes none. A
    /// catalog zone that writes none answers loopback alone, and that default is not here.
    pub fn query_from_written(&self) -> Option<&[dns_proto::IpNet]> {
        self.query_from
            .as_deref()
            .filter(|_| !self.query_from_default)
    }

    /// These values with the member keys of the zone's `zone.toml`, or with `None` where it names
    /// no catalog zone.
    #[must_use]
    pub fn with_member(self, member: Option<Member>) -> Self {
        Self { member, ..self }
    }

    /// The member keys of the zone, where its `zone.toml` names a catalog zone of this server.
    pub fn member(&self) -> Option<&Member> {
        self.member.as_ref()
    }
}
