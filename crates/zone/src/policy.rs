//! The update policy of a zone: who can change which names and types of it with an RFC 2136 update.
//!
//! The policy lives here rather than in `config` because two places check it: `pipeline` before an
//! update waits in the queue, and `config` under the lock of the zone. Neither depends on the
//! other, and both reach `zone`. `config` reads it from `zone.toml`, and this module holds
//! what it read, and says whether it covers an update ([`Zone::allows`]).

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use dns_proto::{IpNet, Name, Prerequisite, RecordType, Update, UpdateRecord};

use crate::Zone;

#[cfg(test)]
thread_local! {
    /// The rules that [`Zone::rules_cover`] read on this thread, which a test of the cost of a
    /// refresh bounds.
    pub(crate) static RULE_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How an update reached the server, as far as the policy of a zone tells them apart: a rule that
/// does not take UDP covers an update over a stream alone. This crate does not depend on `core`,
/// so it names the two ways itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Over UDP: the sender is whoever the datagram names, so a rule has to take it.
    Udp,
    /// Over TCP or TLS: a connection, which every rule takes.
    Stream,
}

impl Zone {
    /// Whether the policy of the zone lets `sender` make `update`, which came over `transport`.
    ///
    /// The rules whose `from` holds the sender, and which take UDP where the update came over it,
    /// are the rules of this update. Each record of both sections must be covered by one of them.
    /// A condition reads the zone, so it is held to the names of a rule and not to its types: the
    /// "name not in use" of a DHCP server (RFC 4703) is type ANY. A deletion of every set at a name
    /// is held to each type that the name holds in this zone, before the update, except the SOA
    /// and the NS set at the apex, which that deletion keeps. A rule by address never covers the
    /// SOA or the NS set at the apex. A zone without a policy allows nothing, and so does a sender
    /// outside every rule, an update of no record included.
    pub fn allows(&self, update: &Update<'_>, sender: IpAddr, transport: Transport) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        let rules = policy.rules_of(sender, transport);
        if rules.is_empty() {
            return false;
        }
        let read = update.prerequisites().iter().all(|condition| {
            let name = match condition {
                Prerequisite::InUse(name) | Prerequisite::NotInUse(name) => name,
                Prerequisite::Exists { name, .. } | Prerequisite::Absent { name, .. } => name,
                Prerequisite::Holds(record) => &record.name,
            };
            rules.iter().any(|rule| rule.covers_name(name))
        });
        // A name deleted twice reads the same types twice, so the second one is skipped. A name
        // with many records, deleted by every record of an update, would read them all each time.
        // Review found it.
        let mut deleted = HashSet::new();
        read && update.updates().iter().all(|change| match change {
            UpdateRecord::DeleteName(name) if !deleted.insert(crate::key_of(name)) => true,
            change => self.covers_change(change, &rules),
        })
    }

    /// The rules of this zone of `sender`, over `transport`, the rules of an update of
    /// that sender as [`Zone::allows`] reads them: none for a zone without a policy. A refresh of
    /// aging takes them once for its update. Review found a refresh that read every rule for each
    /// record that it moved.
    pub(crate) fn rules_of(&self, sender: IpAddr, transport: Transport) -> Vec<&UpdateRule> {
        self.policy
            .as_ref()
            .map_or_else(Vec::new, |policy| policy.rules_of(sender, transport))
    }

    /// Whether `rules` cover the set of `name` and `rtype`, as [`Zone::allows`] reads an add: a
    /// rule by address never covers the SOA or the NS set at the apex.
    pub(crate) fn rules_cover(
        &self,
        rules: &[&UpdateRule],
        name: &Name<'_>,
        rtype: RecordType,
    ) -> bool {
        !self.apex_only(name, rtype)
            && rules.iter().any(|rule| {
                #[cfg(test)]
                RULE_VISITS.with(|visits| visits.set(visits.get() + 1));
                rule.covers_name(name) && rule.types.covers(rtype)
            })
    }

    /// Whether `rules` cover one record of the update section.
    fn covers_change(&self, change: &UpdateRecord<'_>, rules: &[&UpdateRule]) -> bool {
        let set = |name: &Name<'_>, rtype: RecordType| self.rules_cover(rules, name, rtype);
        match change {
            UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => {
                set(&record.name, record.record_type())
            }
            UpdateRecord::DeleteSet { name, rtype } => set(name, *rtype),
            // Each type by any rule of the name, as each record of the update is, because a set
            // deleted one by one takes that too. The name needs a rule though it holds nothing.
            // Review found the first version asking for one rule of every type.
            UpdateRecord::DeleteName(name) => {
                let named: Vec<&&UpdateRule> =
                    rules.iter().filter(|rule| rule.covers_name(name)).collect();
                let mut types: Vec<RecordType> = self
                    .types_at(name)
                    .filter(|rtype| !self.apex_only(name, *rtype))
                    .collect();
                types.sort_unstable_by_key(|rtype| rtype.value());
                types.dedup();
                !named.is_empty()
                    && types
                        .iter()
                        .all(|rtype| named.iter().any(|rule| rule.types.covers(*rtype)))
            }
        }
    }

    /// Whether a set is the SOA or the NS set at the apex, which a rule by address never covers.
    fn apex_only(&self, name: &Name<'_>, rtype: RecordType) -> bool {
        (rtype == RecordType::SOA || rtype == RecordType::NS) && name == &self.apex
    }
}

/// The rules of a zone, in the order `zone.toml` writes them, and its aging. A zone without a
/// policy takes no update, so a policy holds at least one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePolicy {
    rules: Vec<UpdateRule>,
    aging: Option<Aging>,
}

impl UpdatePolicy {
    /// The policy of these rules with no aging, or `None` for no rule at all, which is no policy.
    pub fn new(rules: Vec<UpdateRule>) -> Option<Self> {
        (!rules.is_empty()).then_some(Self { rules, aging: None })
    }

    /// The same policy with `aging`, or with none for `None`.
    pub fn with_aging(self, aging: Option<Aging>) -> Self {
        Self { aging, ..self }
    }

    /// The rules of `sender`, over `transport`, in the order of `zone.toml`.
    fn rules_of(&self, sender: IpAddr, transport: Transport) -> Vec<&UpdateRule> {
        let sender = sender.to_canonical();
        self.rules
            .iter()
            .filter(|rule| rule.covers_sender(sender) && (rule.udp || transport != Transport::Udp))
            .collect()
    }

    pub fn rules(&self) -> &[UpdateRule] {
        &self.rules
    }

    /// The octets that the policy holds on the heap, for [`Zone::footprint`]: its rules, and the
    /// networks, the names and the types of each, at their capacities.
    pub(crate) fn heap_bound(&self) -> usize {
        use crate::footprint::{items, sum};
        let rule = |rule: &UpdateRule| {
            let types = match &rule.types {
                UpdateTypes::Every => 0,
                UpdateTypes::Only(types) => items::<RecordType>(types.capacity()),
            };
            sum([
                items::<IpNet>(rule.networks.capacity()),
                items::<NamePattern>(rule.names.capacity()),
                sum(rule.names.iter().map(|pattern| pattern.name.heap_bound())),
                types,
            ])
        };
        sum([
            items::<UpdateRule>(self.rules.capacity()),
            sum(self.rules.iter().map(rule)),
        ])
    }

    /// The aging of the zone, `[update.aging]` of `zone.toml`, or `None` where the records that
    /// updates add never age.
    pub fn aging(&self) -> Option<&Aging> {
        self.aging.as_ref()
    }
}

/// `[update.aging]` of `zone.toml`: how long a record that an update added keeps its time before a
/// refresh moves it, and how long after that the record goes where nobody refreshes it.
/// [`Aging::new`] is the one way to make one, so each interval is within its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aging {
    no_refresh_interval: Duration,
    refresh_interval: Duration,
}

impl Aging {
    /// The interval where `zone.toml` names none: 7 days.
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(7 * 86_400);
    /// The shortest interval: 1 hour.
    pub const MIN_INTERVAL: Duration = Duration::from_secs(3_600);
    /// The longest interval: 365 days.
    pub const MAX_INTERVAL: Duration = Duration::from_secs(365 * 86_400);

    /// The aging of these intervals, or `None` where one is outside
    /// [`Aging::MIN_INTERVAL`]..=[`Aging::MAX_INTERVAL`].
    pub fn new(no_refresh_interval: Duration, refresh_interval: Duration) -> Option<Self> {
        let bounds = Self::MIN_INTERVAL..=Self::MAX_INTERVAL;
        (bounds.contains(&no_refresh_interval) && bounds.contains(&refresh_interval)).then_some(
            Self {
                no_refresh_interval,
                refresh_interval,
            },
        )
    }

    /// The interval after a refresh where a further refresh moves no time.
    pub fn no_refresh_interval(&self) -> Duration {
        self.no_refresh_interval
    }

    /// The interval after the no-refresh interval where a refresh still keeps the record.
    pub fn refresh_interval(&self) -> Duration {
        self.refresh_interval
    }
}

/// One reading of the clock of aging, for one update. The applier reads it once, under its lock,
/// for a client update of a zone with `[update.aging]`, and hands it to [`Zone::update_aged`]. The
/// clock that gives it is outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgingNow {
    /// The clock runs: a new record takes this time, and an open gate moves times to it.
    Running(crate::Refreshed),
    /// The clock is held after a step: a new record takes this time, and no time moves.
    Held(crate::Refreshed),
    /// No safe time: aging.clock fails closed with no time, or the time is outside the range of a
    /// mark. A new record takes no time and stays static, and no time moves. The update still
    /// changes its records.
    Unavailable,
}

/// One `[[update.allow]]` of `zone.toml`: the networks a sender can come from, the names and the
/// types they can change, and whether the update can come over UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRule {
    networks: Vec<IpNet>,
    names: Vec<NamePattern>,
    types: UpdateTypes,
    udp: bool,
}

impl UpdateRule {
    /// A rule, or `None` where it names no network or no name, which would cover nothing.
    pub fn new(
        networks: Vec<IpNet>,
        names: Vec<NamePattern>,
        types: UpdateTypes,
        udp: bool,
    ) -> Option<Self> {
        (!networks.is_empty() && !names.is_empty()).then_some(Self {
            networks,
            names,
            types,
            udp,
        })
    }

    /// The networks of `from`, which a sender comes from.
    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    pub fn names(&self) -> &[NamePattern] {
        &self.names
    }

    pub fn types(&self) -> &UpdateTypes {
        &self.types
    }

    /// Whether the rule takes an update over UDP, where a sender can forge its address. `false`
    /// unless the rule says so.
    pub fn udp(&self) -> bool {
        self.udp
    }

    /// Whether a network of `from` holds `sender`.
    pub fn covers_sender(&self, sender: IpAddr) -> bool {
        self.networks.iter().any(|net| net.contains(sender))
    }

    /// Whether a pattern of `names` covers `name`.
    pub fn covers_name(&self, name: &Name<'_>) -> bool {
        self.names.iter().any(|pattern| pattern.covers(name))
    }
}

/// A name of a rule: a name itself, or `*.` and a name, which covers every name below that name
/// and not the name itself. [`NamePattern::parse`] is the one way to make one, so no pattern holds
/// a `*` in a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamePattern {
    name: Name<'static>,
    below: bool,
}

impl NamePattern {
    /// The pattern written as `text`: `*.` and a name for the names below it, or a name. `None` for
    /// text that is neither, such as a `*` anywhere but as the whole first label.
    pub fn parse(text: &str) -> Option<Self> {
        let (rest, below) = match text.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (text, false),
        };
        Name::from_text(rest)
            .filter(|name| !has_star(name))
            .map(|name| Self { name, below })
    }

    /// The name the pattern starts from.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// Whether the pattern covers the names below [`NamePattern::name`] rather than that name.
    pub fn below(&self) -> bool {
        self.below
    }

    /// Whether the pattern covers `name`.
    pub fn covers(&self, name: &Name<'_>) -> bool {
        match self.below {
            true => name != &self.name && name.is_subdomain_of(&self.name),
            false => name == &self.name,
        }
    }
}

/// Whether a label of `name` holds a `*`, which a pattern writes as its first label alone. A `*`
/// inside a label, such as `host*`, reads as a pattern and would match a name of that spelling
/// alone. Review found it taken.
fn has_star(name: &Name<'_>) -> bool {
    name.labels().any(|label| label.contains(&b'*'))
}

/// The types a rule covers: every type, written `*`, or a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateTypes {
    Every,
    Only(Vec<RecordType>),
}

impl UpdateTypes {
    /// Whether the rule covers records of `rtype`.
    pub fn covers(&self, rtype: RecordType) -> bool {
        match self {
            Self::Every => true,
            Self::Only(types) => types.contains(&rtype),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// `*.dhcp.home.arpa` covers every name below `dhcp.home.arpa` and not that name, and a name
    /// covers itself alone, in any case.
    #[test]
    fn a_pattern_covers_what_it_says() {
        let below = NamePattern::parse("*.dhcp.home.arpa").unwrap();
        assert!(below.covers(&name("laptop.dhcp.home.arpa")));
        assert!(below.covers(&name("a.b.dhcp.home.arpa")));
        assert!(!below.covers(&name("dhcp.home.arpa")));
        assert!(!below.covers(&name("home.arpa")));
        let exact = NamePattern::parse("printer.home.arpa").unwrap();
        assert!(exact.covers(&name("PRINTER.home.arpa")));
        assert!(!exact.covers(&name("x.printer.home.arpa")));
    }

    /// A `*` anywhere but the first label is no pattern.
    #[test]
    fn a_star_stands_first_or_nowhere() {
        assert!(NamePattern::parse("a.*.home.arpa").is_none());
        assert!(NamePattern::parse("*.*.home.arpa").is_none());
        assert!(NamePattern::parse("*").is_none());
        assert!(NamePattern::parse("host*.home.arpa").is_none());
        assert!(NamePattern::parse("*.dh*cp.home.arpa").is_none());
        assert!(
            NamePattern::parse("\\042.home.arpa").is_none(),
            "an escaped star"
        );
        assert!(NamePattern::parse("*.home.arpa").is_some());
    }

    /// A rule names a network and a name, and a policy names a rule.
    #[test]
    fn a_rule_and_a_policy_cover_something() {
        let net = IpNet::parse("192.168.1.2").unwrap();
        let names = vec![NamePattern::parse("*.dhcp.home.arpa").unwrap()];
        assert!(UpdateRule::new(Vec::new(), names.clone(), UpdateTypes::Every, false).is_none());
        assert!(UpdateRule::new(vec![net], Vec::new(), UpdateTypes::Every, false).is_none());
        let rule = UpdateRule::new(vec![net], names, UpdateTypes::Every, true).unwrap();
        assert!(UpdatePolicy::new(Vec::new()).is_none());
        let policy = UpdatePolicy::new(vec![rule]).unwrap();
        assert!(policy.rules()[0].udp());
        let only = UpdateTypes::Only(vec![RecordType::A, RecordType::DHCID]);
        assert!(only.covers(RecordType::A) && !only.covers(RecordType::TXT));
        assert!(UpdateTypes::Every.covers(RecordType::TXT));
        assert_eq!(policy.aging(), None);
    }

    /// Each interval of aging is from 1 hour to 365 days, both ends taken, and a policy keeps the
    /// aging that it is given.
    #[test]
    fn an_interval_of_aging_is_from_an_hour_to_a_year() {
        let hour = Duration::from_secs(3_600);
        let year = Duration::from_secs(365 * 86_400);
        let week = Aging::DEFAULT_INTERVAL;
        assert_eq!(week, Duration::from_secs(604_800));
        for (no_refresh, refresh, holds) in [
            (hour, hour, true),
            (year, year, true),
            (week, week, true),
            (hour - Duration::from_secs(1), week, false),
            (week, hour - Duration::from_secs(1), false),
            (year + Duration::from_secs(1), week, false),
            (week, year + Duration::from_secs(1), false),
            (Duration::ZERO, week, false),
        ] {
            let aging = Aging::new(no_refresh, refresh);
            assert_eq!(aging.is_some(), holds, "{no_refresh:?} {refresh:?}");
            if let Some(aging) = aging {
                assert_eq!(
                    (aging.no_refresh_interval(), aging.refresh_interval()),
                    (no_refresh, refresh)
                );
            }
        }
        let net = IpNet::parse("192.168.1.2").unwrap();
        let names = vec![NamePattern::parse("*.dhcp.home.arpa").unwrap()];
        let rule = UpdateRule::new(vec![net], names, UpdateTypes::Every, true).unwrap();
        let aging = Aging::new(hour, week);
        let policy = UpdatePolicy::new(vec![rule]).unwrap().with_aging(aging);
        assert_eq!(policy.aging(), aging.as_ref());
        assert_eq!(policy.with_aging(None).aging(), None);
    }
}
