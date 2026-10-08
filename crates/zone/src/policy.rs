//! The update policy of a zone: who can change which names and types of it with an RFC 2136 update
//! (`docs/09-authoritative-zones/05-dynamic-updates.md`, ADR-071).
//!
//! The policy lives here rather than in `config` because two places check it: `pipeline` before an
//! update waits in the queue, and `config` under the lock of the zone. Neither depends on the
//! other, and both reach `zone` (ADR-073). `config` reads it from `zone.toml`, and this module holds
//! what it read. Whether a rule covers an update is the next step of the feature.

use dns_proto::{IpNet, Name, RecordType};

/// The rules of a zone, in the order `zone.toml` writes them. A zone without a policy takes no
/// update, so a policy holds at least one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePolicy {
    rules: Vec<UpdateRule>,
}

impl UpdatePolicy {
    /// The policy of these rules, or `None` for no rule at all, which is no policy.
    pub fn new(rules: Vec<UpdateRule>) -> Option<Self> {
        (!rules.is_empty()).then_some(Self { rules })
    }

    pub fn rules(&self) -> &[UpdateRule] {
        &self.rules
    }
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
    /// unless the rule says so (ADR-071).
    pub fn udp(&self) -> bool {
        self.udp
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
    }
}
