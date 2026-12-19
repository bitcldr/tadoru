//! The member keys of the `zone.toml` of a primary zone and the `query_from` that its file
//! writes, which a read of the zone shows, and what a member of a secondary catalog zone takes
//! from its catalog.

use dns_proto::{Name, heap_block};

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

/// What a member of a secondary catalog zone is to its catalog, as `config` read it: the keys that
/// the sync writes in its `zone.toml`, the profile of the catalog that it takes its settings from,
/// and the settings that its own file writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    catalog: ZoneId,
    label: String,
    groups: Vec<String>,
    profile: Option<String>,
    set_here: Vec<&'static str>,
}

impl Consumer {
    /// The member of the secondary catalog zone `catalog` at the label `label`, in the text form
    /// of `member_label`, with its stored `groups`, the `name` of the first profile of its catalog
    /// that names one of them, and `set_here`, the member settings that its own `zone.toml` writes.
    #[must_use]
    pub fn new(
        catalog: ZoneId,
        label: String,
        groups: Vec<String>,
        profile: Option<String>,
        set_here: Vec<&'static str>,
    ) -> Self {
        Self {
            catalog,
            label,
            groups,
            profile,
            set_here,
        }
    }

    /// The heap that the member holds, for the footprint of the zone.
    pub(crate) fn heap_bound(&self) -> usize {
        sum([
            heap_block(self.catalog.0.capacity()),
            heap_block(self.label.capacity()),
            items::<String>(self.groups.capacity()),
            sum(self.groups.iter().map(|group| heap_block(group.capacity()))),
            self.profile
                .as_ref()
                .map_or(0, |profile| heap_block(profile.capacity())),
            items::<&'static str>(self.set_here.capacity()),
        ])
    }

    /// `member_of`: the id of the secondary catalog zone that made the zone.
    pub fn catalog(&self) -> &ZoneId {
        &self.catalog
    }

    /// `member_label`, in its text form.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `member_groups`: the groups of the member that name a profile of its catalog.
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// The `name` of the profile that the member takes its settings from, or `None`.
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// The member settings that the member's own `zone.toml` writes, in the order of the keys of a
    /// profile.
    pub fn set_here(&self) -> &[&'static str] {
        &self.set_here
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

    /// These values with `consumer`, where the zone is a member of a secondary catalog zone, and
    /// with `notify` and `transfer` marked where they come from the catalog and not from the
    /// member's own `zone.toml`.
    #[must_use]
    pub fn with_consumer(
        self,
        consumer: Option<Consumer>,
        notify_taken: bool,
        transfer_taken: bool,
    ) -> Self {
        Self {
            consumer,
            notify_taken,
            transfer_taken,
            ..self
        }
    }

    /// What the zone is to the secondary catalog zone that made it, or `None`.
    pub fn consumer(&self) -> Option<&Consumer> {
        self.consumer.as_ref()
    }

    /// The notify list that the `zone.toml` of the zone writes, `None` where it writes none. A
    /// member that takes the list of its catalog writes none.
    pub fn notify_written(&self) -> Option<&crate::NotifyTargets> {
        self.notify.as_ref().filter(|_| !self.notify_taken)
    }

    /// The rules of zone transfers that the `zone.toml` of the zone writes, `None` where it writes
    /// none. A member that takes the rules of its catalog writes none.
    pub fn transfer_written(&self) -> Option<&crate::TransferRules> {
        self.transfer.as_ref().filter(|_| !self.transfer_taken)
    }

    /// These values with `notify_key` and the key of `notifiers` marked where they come from the
    /// catalog of a member, from `[member]` or a `[[group]]`, and not from its own `zone.toml`.
    #[must_use]
    pub fn with_taken_keys(self, notify_key: bool, primary_key: bool) -> Self {
        Self {
            notify_key_taken: notify_key,
            primary_key_taken: primary_key,
            ..self
        }
    }

    /// The key of the NOTIFY that the `zone.toml` of the zone names, `None` where it names none. A
    /// member that takes the key of its catalog names none.
    pub fn notify_key_written(&self) -> Option<&Name<'static>> {
        self.notify_key.as_ref().filter(|_| !self.notify_key_taken)
    }

    /// The key of the primaries that the `zone.toml` of the zone names, `None` where it names none.
    /// A member that takes the key of its catalog names none.
    pub fn primary_key_written(&self) -> Option<&Name<'static>> {
        self.notifiers
            .as_ref()
            .and_then(crate::Notifiers::key)
            .filter(|_| !self.primary_key_taken)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use dns_proto::Name;

    use super::*;
    use crate::{NotifyTargets, TransferRules, Zone};

    /// The member `shop` of the secondary catalog zone `partner`.
    fn consumer() -> Consumer {
        Consumer::new(
            ZoneId::new("partner").unwrap(),
            String::from("xcagvnti"),
            vec![String::from("fast"), String::from("operator-x-foo")],
            Some(String::from("fast")),
            vec!["query_from", "min_refresh"],
        )
    }

    /// The footprint of a zone counts what a member is to its catalog, as it counts the member keys
    /// of a primary. Break: the consumer left out of the footprint of the overrides.
    #[test]
    fn the_footprint_counts_the_consumer() {
        let zone = || {
            Zone::unloaded(
                ZoneId::new("shop").unwrap(),
                Name::from_text("shop.example").unwrap(),
            )
        };
        let plain = zone();
        let member = zone().with_overrides(Overrides::default().with_consumer(
            Some(consumer()),
            false,
            false,
        ));
        assert!(
            member.footprint() >= plain.footprint() + "xcagvnti".len() + "operator-x-foo".len(),
            "{} against {}",
            member.footprint(),
            plain.footprint()
        );
    }

    /// `notify` and `transfer` that a member takes from its catalog are not the member's own, and
    /// the same values written in its own file are. Break: a mark that hides its own value too.
    #[test]
    fn taken_values_are_not_written() {
        let notify = NotifyTargets::default();
        let transfer = TransferRules::default();
        let values = Overrides::default()
            .with_notify(Some(notify.clone()))
            .with_transfer(Some(transfer.clone()));
        let taken = values.clone().with_consumer(Some(consumer()), true, true);
        assert_eq!(taken.notify(), Some(&notify), "in force");
        assert_eq!(taken.notify_written(), None);
        assert_eq!(taken.transfer(), Some(&transfer), "in force");
        assert_eq!(taken.transfer_written(), None);
        let own = values.with_consumer(Some(consumer()), false, false);
        assert_eq!(own.notify_written(), Some(&notify));
        assert_eq!(own.transfer_written(), Some(&transfer));
        assert_eq!(own.consumer().map(Consumer::profile), Some(Some("fast")));
    }
}
