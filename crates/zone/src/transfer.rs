//! Who can transfer a zone, and what a transfer of it sends (`docs/12-zone-replication/02-axfr.md`,
//! ADR-190 and ADR-303).
//!
//! The rules live here rather than in `config` because two crates read them: `config` checks them
//! as it reads a revision, and `pipeline` asks them for each transfer. Neither depends on the
//! other, and both reach `zone` (ADR-073).

use std::net::IpAddr;

use dns_proto::{IpNet, Record, RecordType};

use crate::{KEY, Zone, key_in};

#[cfg(test)]
mod tests;

/// The client that asks for a transfer. The address is the one that `query_from` judges: the peer
/// of the connection, or the client that a trusted PROXY header names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    address: IpAddr,
}

impl Requester {
    /// The client at `address`, read canonical: an IPv4 client that a dual-stack socket gives as
    /// `::ffff:192.0.2.1` is `192.0.2.1`, as the pipeline reads it for `query_from`.
    pub fn new(address: IpAddr) -> Self {
        Self {
            address: address.to_canonical(),
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }
}

/// One `[[transfer.allow]]` table: the conditions that a client must all match. This build has one
/// condition, `from`. `05-tsig.md` adds `key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRule {
    networks: Vec<IpNet>,
}

impl TransferRule {
    /// The most networks that the `from` of one rule holds (ADR-190 point 2).
    pub const MAX_NETWORKS: usize = 64;

    /// A rule, or `None` where `from` names no network, which would allow nobody, or more than
    /// [`TransferRule::MAX_NETWORKS`].
    pub fn new(networks: Vec<IpNet>) -> Option<Self> {
        (1..=Self::MAX_NETWORKS)
            .contains(&networks.len())
            .then_some(Self { networks })
    }

    /// The networks of `from`, which a client comes from.
    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    /// Whether every condition of the rule matches `requester`: a network of `from` holds its
    /// address.
    pub fn allows(&self, requester: &Requester) -> bool {
        self.networks
            .iter()
            .any(|net| net.contains(requester.address))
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
    /// The most rules that one file holds (ADR-190 point 2).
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
        let soa = self
            .names
            .get(key_in(&self.apex, &mut [0; KEY]))
            .and_then(|held| held.of(RecordType::SOA).first());
        // By type, so no SOA sits between the two ends whatever the zone holds. A zone holds one.
        let middle = self
            .holds()
            .filter(move |record| soa.is_some() && record.record_type() != RecordType::SOA);
        soa.into_iter().chain(middle).chain(soa)
    }
}
