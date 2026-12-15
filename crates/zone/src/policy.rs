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
/// so it names the ways itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Over UDP: the sender is whoever the datagram names, so a rule has to take it.
    Udp,
    /// Over UDP behind a PROXY header, or with a client that a relay claims. The address is a
    /// claim that anybody who forges the relay chooses, so only a rule with `key` takes it, where
    /// the rule takes UDP, and `from` judges the claim.
    Relayed,
    /// Over TCP or TLS: a connection, which every rule takes.
    Stream,
}

/// Who sent an update, as the policy reads it: the address, the way it came, and the TSIG key
/// whose signature passed every check of the request. It is one value from the query path to the
/// second check of the applier, so no part of it is lost on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    address: IpAddr,
    way: Transport,
    key: Option<Name<'static>>,
}

impl Sender {
    /// The unsigned sender at `address`, read canonical, that came `way`.
    pub fn new(address: IpAddr, way: Transport) -> Self {
        Self {
            address: address.to_canonical(),
            way,
            key: None,
        }
    }

    /// The same sender, signed by the key `name`.
    #[must_use]
    pub fn with_key(self, name: Name<'static>) -> Self {
        Self {
            key: Some(name),
            ..self
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn way(&self) -> Transport {
        self.way
    }

    /// The key that signed the update, or `None` for an unsigned one.
    pub fn key(&self) -> Option<&Name<'static>> {
        self.key.as_ref()
    }
}

impl Zone {
    /// Whether the policy of the zone lets `sender` make `update`.
    ///
    /// The rules whose every condition matches the sender ([`UpdateRule::takes`]) are the rules of
    /// this update. Each record of both sections must be covered by one of them.
    /// A condition reads the zone, so it is held to the names of a rule and not to its types: the
    /// "name not in use" of a DHCP server (RFC 4703) is type ANY. A deletion of every set at a name
    /// is held to each type that the name holds in this zone, before the update, except the SOA
    /// and the NS set at the apex, which that deletion keeps. Only a rule with `key` covers the
    /// SOA or the NS set at the apex (RFC 3007 section 3.1.1). A zone without a policy allows
    /// nothing, and so does a sender outside every rule, an update of no record included.
    pub fn allows(&self, update: &Update<'_>, sender: &Sender) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        let rules = policy.rules_of(sender);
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

    /// The rules of this zone of `sender`, the rules of an update of that sender as
    /// [`Zone::allows`] reads them: none for a zone without a policy. A refresh of
    /// aging takes them once for its update. Review found a refresh that read every rule for each
    /// record that it moved.
    pub(crate) fn rules_of(&self, sender: &Sender) -> Vec<&UpdateRule> {
        self.policy
            .as_ref()
            .map_or_else(Vec::new, |policy| policy.rules_of(sender))
    }

    /// Whether `rules` cover the set of `name` and `rtype`, as [`Zone::allows`] reads an add. The
    /// SOA and the NS set at the apex are held to each rule: only a rule with `key` covers them,
    /// where its types do. So a signed sender that a rule without `key` matches still cannot
    /// change them by that rule.
    pub(crate) fn rules_cover(
        &self,
        rules: &[&UpdateRule],
        name: &Name<'_>,
        rtype: RecordType,
    ) -> bool {
        let apex = self.apex_only(name, rtype);
        rules.iter().any(|rule| {
            #[cfg(test)]
            RULE_VISITS.with(|visits| visits.set(visits.get() + 1));
            (!apex || !rule.keys.is_empty()) && rule.covers_name(name) && rule.types.covers(rtype)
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
    /// The most rules with `key` that one policy holds. The rules without `key` have no cap here,
    /// because they name no key, and so add no place to the uses of a key.
    pub const MAX_KEYED_RULES: usize = 16;

    /// The policy of these rules with no aging, or `None` for no rule at all, which is no policy,
    /// and for more than [`UpdatePolicy::MAX_KEYED_RULES`] rules with `key`.
    pub fn new(rules: Vec<UpdateRule>) -> Option<Self> {
        let keyed = rules.iter().filter(|rule| !rule.keys.is_empty()).count();
        (!rules.is_empty() && keyed <= Self::MAX_KEYED_RULES).then_some(Self { rules, aging: None })
    }

    /// The same policy with `aging`, or with none for `None`.
    pub fn with_aging(self, aging: Option<Aging>) -> Self {
        Self { aging, ..self }
    }

    /// The rules that `sender` matches, in the order of `zone.toml`.
    fn rules_of(&self, sender: &Sender) -> Vec<&UpdateRule> {
        self.rules
            .iter()
            .filter(|rule| rule.takes(sender))
            .collect()
    }

    /// Whether a rule names `sender` ([`UpdateRule::names_sender`]). The update path reads it to
    /// tell a sender that the zone exists.
    pub fn names_sender(&self, sender: &Sender) -> bool {
        self.rules.iter().any(|rule| rule.names_sender(sender))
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
                items::<Name<'static>>(rule.keys.capacity()),
                sum(rule.keys.iter().map(Name::heap_bound)),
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

/// One `[[update.allow]]` of `zone.toml`: the networks a sender can come from, the TSIG keys
/// that sign, the names and the types they can change, and whether the update can come over UDP.
/// A rule has `from`, `key` or both, and every condition must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRule {
    /// Empty where the rule has no `from`.
    networks: Vec<IpNet>,
    /// Empty where the rule has no `key`. Each once, in the order of the file.
    keys: Vec<Name<'static>>,
    names: Vec<NamePattern>,
    types: UpdateTypes,
    udp: bool,
}

impl UpdateRule {
    /// The most names of keys that the `key` of one rule holds.
    pub const MAX_KEYS: usize = 8;

    /// A rule of `from` alone, or `None` where it names no network or no name, which would cover
    /// nothing.
    pub fn new(
        networks: Vec<IpNet>,
        names: Vec<NamePattern>,
        types: UpdateTypes,
        udp: bool,
    ) -> Option<Self> {
        (!networks.is_empty())
            .then(|| Self::with_keys(networks, Vec::new(), names, types, udp))
            .flatten()
    }

    /// A rule of `from`, of `key`, or of both. `None` where it names neither, where it names no
    /// name, or more than [`UpdateRule::MAX_KEYS`] keys. A rule with no condition on the sender
    /// would let every sender in.
    pub fn with_keys(
        networks: Vec<IpNet>,
        keys: Vec<Name<'static>>,
        names: Vec<NamePattern>,
        types: UpdateTypes,
        udp: bool,
    ) -> Option<Self> {
        let holds = !networks.is_empty() || !keys.is_empty();
        (holds && keys.len() <= Self::MAX_KEYS && !names.is_empty()).then_some(Self {
            networks,
            keys,
            names,
            types,
            udp,
        })
    }

    /// The networks of `from`, which a sender comes from. Empty where the rule has no `from`.
    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    /// The names of `key`. Empty where the rule has no `key`.
    pub fn keys(&self) -> &[Name<'static>] {
        &self.keys
    }

    /// Whether the rule names the key `name`, in any case.
    pub fn names_key(&self, name: &Name<'_>) -> bool {
        self.keys.iter().any(|key| key == name)
    }

    pub fn names(&self) -> &[NamePattern] {
        &self.names
    }

    pub fn types(&self) -> &UpdateTypes {
        &self.types
    }

    /// Whether the rule takes an update over UDP, where a sender can forge its address. The
    /// configuration gives `false` to a rule without `key`, and `true` to one with `key`, unless
    /// the rule says otherwise.
    pub fn udp(&self) -> bool {
        self.udp
    }

    /// Whether a network of `from` holds `sender`. False for a rule with no `from`.
    pub fn covers_sender(&self, sender: IpAddr) -> bool {
        self.networks.iter().any(|net| net.contains(sender))
    }

    /// Whether the rule names `sender`, whatever the condition of UDP. A network of `from` holds
    /// its address where the rule has `from`, and its key is one of `key` where the rule has
    /// `key`. So an unsigned sender never matches a rule with `key`. A sender of
    /// [`Transport::Relayed`] is named by a rule with `key` alone, because its address is a claim.
    pub fn names_sender(&self, sender: &Sender) -> bool {
        let from = self.networks.is_empty() || self.covers_sender(sender.address);
        let key = self.keys.is_empty() || sender.key().is_some_and(|key| self.names_key(key));
        let relay = sender.way != Transport::Relayed || !self.keys.is_empty();
        from && key && relay
    }

    /// Whether every condition of the rule matches `sender`, the way included: a stream always,
    /// UDP where the rule takes it, and a relayed datagram where the rule takes UDP and has `key`.
    pub fn takes(&self, sender: &Sender) -> bool {
        let way = match sender.way {
            Transport::Stream => true,
            Transport::Udp | Transport::Relayed => self.udp,
        };
        way && self.names_sender(sender)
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
