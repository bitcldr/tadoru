//! Who can transfer a zone, and what a transfer of it sends.
//!
//! The rules live here rather than in `config` because two crates read them: `config` checks them
//! as it reads a revision, and `pipeline` asks them for each transfer. Neither depends on the
//! other, and both reach `zone`.

use std::net::IpAddr;
use std::sync::Arc;

use dns_proto::{IpNet, Name, Record, RecordType};

use crate::{Origin, Zone, Zones};

mod forward;

pub use forward::UpdateForward;

#[cfg(test)]
mod tests;

/// The client that asks for a transfer. The address is the one that `query_from` judges: the peer
/// of the connection, or the client that a trusted PROXY header names. The key is the one whose
/// TSIG record passed every check of the request, and `None` for a request with no record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    address: IpAddr,
    key: Option<Name<'static>>,
}

impl Requester {
    /// The unsigned client at `address`, read canonical: an IPv4 client that a dual-stack socket
    /// gives as `::ffff:192.0.2.1` is `192.0.2.1`, as the pipeline reads it for `query_from`.
    pub fn new(address: IpAddr) -> Self {
        Self {
            address: address.to_canonical(),
            key: None,
        }
    }

    /// The same client, signed by the key `name`.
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

    /// The key that signed the request, or `None` for an unsigned request.
    pub fn key(&self) -> Option<&Name<'static>> {
        self.key.as_ref()
    }
}

/// One `[[transfer.allow]]` table, or one `[[update.forward]]`: the conditions that a client must
/// all match. A rule has `from`, `key` or both, and never neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRule {
    /// Empty where the rule has no `from`.
    networks: Vec<IpNet>,
    /// Empty where the rule has no `key`. Each once, in the order of the file.
    keys: Vec<Name<'static>>,
}

impl TransferRule {
    /// The most networks that the `from` of one rule holds.
    pub const MAX_NETWORKS: usize = 64;

    /// The most names of keys that the `key` of one rule holds.
    pub const MAX_KEYS: usize = 8;

    /// A rule of `from` alone, or `None` where `from` names no network, which would allow nobody,
    /// or more than [`TransferRule::MAX_NETWORKS`].
    pub fn new(networks: Vec<IpNet>) -> Option<Self> {
        (!networks.is_empty())
            .then(|| Self::with_keys(networks, Vec::new()))
            .flatten()
    }

    /// A rule of 0 to [`TransferRule::MAX_NETWORKS`] networks and 0 to [`TransferRule::MAX_KEYS`]
    /// keys, and at least one of the two. `None` for a rule with neither, because a rule with no
    /// condition would allow every client.
    pub fn with_keys(networks: Vec<IpNet>, keys: Vec<Name<'static>>) -> Option<Self> {
        let fits = networks.len() <= Self::MAX_NETWORKS && keys.len() <= Self::MAX_KEYS;
        let holds = !networks.is_empty() || !keys.is_empty();
        (fits && holds).then_some(Self { networks, keys })
    }

    /// The networks of `from`, which a client comes from. Empty where the rule has no `from`.
    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    /// The names of `key`, in the case that the file wrote. Empty where the rule has no `key`.
    pub fn keys(&self) -> &[Name<'static>] {
        &self.keys
    }

    /// Whether the rule names the key `name`, in any case.
    pub fn names_key(&self, name: &Name<'_>) -> bool {
        self.keys.iter().any(|key| key == name)
    }

    /// Whether every condition of the rule matches `requester`. Where the rule has `from`, a
    /// network holds its address. Where it has `key`, one of the keys signed the request, so an
    /// unsigned request never matches it.
    pub fn allows(&self, requester: &Requester) -> bool {
        let from = self.networks.is_empty()
            || self
                .networks
                .iter()
                .any(|net| net.contains(requester.address));
        let key = self.keys.is_empty() || requester.key().is_some_and(|key| self.names_key(key));
        from && key
    }

    /// Whether the rule can allow a client at `address` that holds the right key: it has no
    /// `from`, or a network of it holds the address. For the warnings of NOTIFY, whose targets are
    /// secondaries that sign where a rule asks for a key.
    pub fn reaches(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.networks.is_empty() || self.networks.iter().any(|net| net.contains(address))
    }
}

/// The `[[transfer.allow]]` rules of a zone, or of `[zones]`, in the order of the file. One rule
/// that allows a client is enough. No rule allows nobody, loopback included, so the default is a
/// zone that no client can transfer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferRules {
    rules: Vec<TransferRule>,
}

impl TransferRules {
    /// The most rules that one file holds.
    pub const MAX_RULES: usize = 16;

    /// These rules, or `None` past [`TransferRules::MAX_RULES`]. No rule is a list too: `allow =
    /// []` in `zone.toml` closes the zone under the rules of `[zones]`.
    pub fn new(rules: Vec<TransferRule>) -> Option<Self> {
        (rules.len() <= Self::MAX_RULES).then_some(Self { rules })
    }

    pub fn rules(&self) -> &[TransferRule] {
        &self.rules
    }

    /// Whether one of the rules allows `requester`.
    pub fn allows(&self, requester: &Requester) -> bool {
        self.rules.iter().any(|rule| rule.allows(requester))
    }

    /// Whether one of the rules can allow a client at `address` that holds its key
    /// ([`TransferRule::reaches`]).
    pub fn reach(&self, address: IpAddr) -> bool {
        self.rules.iter().any(|rule| rule.reaches(address))
    }

    /// The octets that the rules hold on the heap, for [`Zone::footprint`].
    pub(crate) fn heap_bound(&self) -> usize {
        use crate::footprint::{items, sum};
        let networks = self.rules.iter().map(|rule| {
            sum([
                items::<IpNet>(rule.networks.capacity()),
                items::<Name<'static>>(rule.keys.capacity()),
                sum(rule.keys.iter().map(Name::heap_bound)),
            ])
        });
        sum([items::<TransferRule>(self.rules.capacity()), sum(networks)])
    }
}

impl Zone {
    /// The records of one transfer of this zone, in the order of RFC 5936 section 2.2: the SOA
    /// record of the apex, every other record that [`Zone::holds`] gives, and the same SOA record
    /// again. The SOA is the record that the zone holds, its owner in the case of the file, so the
    /// two ends and [`Zone::transferable`] hold the same octets.
    ///
    /// Each record comes once: the records of each name, the NS and DS sets of each cut, and each
    /// glue record. A record turned off, an ANAME and the time of a record are no part of it, because
    /// the zone holds them apart. The records of one name come together, as `holds` walks the map of
    /// names, and no sort runs. A zone that holds no SOA record, which is a stopped zone, gives
    /// nothing, so no stream can lack the SOA at either end.
    pub fn transfer_order(&self) -> impl Iterator<Item = &Record<'static>> {
        let soa = self.soa_record();
        // By type, so no SOA sits between the two ends whatever the zone holds. A zone holds one.
        let middle = self
            .holds()
            .filter(move |record| soa.is_some() && record.record_type() != RecordType::SOA);
        soa.into_iter().chain(middle).chain(soa)
    }
}

impl Zones {
    /// The operator's zone that answers at `name`, its apex, behind the `Arc` that the set shares.
    /// A transfer keeps that `Arc` and sends the version it started with, whatever the set
    /// publishes after it.
    ///
    /// `None` for a name below an apex, for a zone turned off, and for a zone that this build
    /// serves itself. A stopped zone is given, because it answers, with SERVFAIL. One probe of the
    /// index, with the name lowercased on the stack.
    pub fn at_apex(&self, name: &Name<'_>) -> Option<&Arc<Zone>> {
        let lowercase = dns_proto::LowercaseName::of(name);
        let suffix = lowercase.suffixes().next()?;
        self.by_apex
            .get(suffix.bytes())
            .and_then(|at| self.zones.get(*at))
            .filter(|zone| zone.origin == Origin::Operator)
    }

    /// Each operator's zone of this set that answers and whose apex is strictly below the apex of
    /// `zone`, at a cut of `zone` or not, at any depth, in the order of the set. The
    /// transfer of `zone` holds every record of `zone` below such an apex, which the query path
    /// answers from the zone below. So a client that one of them refuses is refused the transfer.
    ///
    /// A stopped zone is one: its `query_from` still guards its names. A zone turned off and a zone
    /// that this build serves itself are not. The walk reads the zones of the set, at most
    /// [`crate::MAX_ZONES`] of an operator, and not the cuts of `zone`.
    pub fn descendants<'s>(&'s self, zone: &'s Zone) -> impl Iterator<Item = &'s Zone> + 's {
        self.answering().map(AsRef::as_ref).filter(move |below| {
            below.origin == Origin::Operator
                && below.apex != zone.apex
                && below.apex.is_subdomain_of(&zone.apex)
        })
    }
}
