//! What the walk learns about the shape of the namespace.
//!
//! A delegation is the set of servers for one zone, with the addresses known for them. It is
//! kept apart from the answer cache, because it is trusted differently and it is never served to
//! a client. See `docs/05-recursive-resolver/01-iterative-resolution.md`.

use std::time::Instant;

use ariadne_core::RecordSet;
use dns_proto::{Class, Name, RData, RecordType};

/// The servers of one zone, and what is known about reaching them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The apex of the zone these servers answer for.
    apex: Name<'static>,
    /// The NS set, with its own lifetime and its own rank.
    servers: Known<RecordSet>,
    /// Addresses known for those names, one set per name and type. Each carries its own lifetime
    /// and its own rank, because the NS set can come from the parent while an address came from
    /// the zone itself.
    addresses: Vec<Known<RecordSet>>,
    /// What is known about signing at this cut.
    signer: Signer,
}

impl Delegation {
    /// A delegation nobody has looked at for DNSSEC yet, which is every delegation of this phase.
    ///
    /// `None` where the parts do not describe one delegation. The NS set has to be owned by the
    /// apex, and each address set has to be an A or AAAA set owned by a server the NS set names.
    /// Every set is class IN, because each class is a namespace of its own.
    /// The reader enforces more than this, because it also knows the zone asked. What is left here
    /// is what no caller holds the context to get wrong on purpose, so a store or a test cannot
    /// build a delegation the reader would have refused on its shape. Crate-private, because only
    /// the reader and the store build one. Review found the first version taking any three parts.
    pub(crate) fn new(
        apex: Name<'static>,
        servers: Known<RecordSet>,
        addresses: Vec<Known<RecordSet>>,
    ) -> Option<Self> {
        let set = servers.value();
        if set.class() != Class::IN || set.rtype() != RecordType::NS || *set.name() != apex {
            return None;
        }
        let named = |owner: &Name<'_>| {
            set.rdata()
                .iter()
                .any(|rdata| matches!(rdata, RData::Ns(target) if target == owner))
        };
        let addressed = addresses.iter().all(|known| {
            let address = known.value();
            address.class() == Class::IN
                && (address.rtype() == RecordType::A || address.rtype() == RecordType::AAAA)
                && named(address.name())
        });
        if !addressed {
            return None;
        }
        Some(Self {
            apex,
            servers,
            addresses,
            signer: Signer::Unknown,
        })
    }

    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn servers(&self) -> &Known<RecordSet> {
        &self.servers
    }

    pub fn addresses(&self) -> &[Known<RecordSet>] {
        &self.addresses
    }

    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The name of each server in the NS set, in the order they arrived.
    pub fn server_names(&self) -> impl Iterator<Item = &Name<'static>> {
        self.servers
            .value()
            .rdata()
            .iter()
            .filter_map(|rdata| match rdata {
                RData::Ns(name) => Some(name),
                _ => None,
            })
    }
}

/// One value, with how far it is trusted and when it dies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known<T> {
    value: T,
    expires_at: Instant,
    source: Source,
}

impl<T> Known<T> {
    pub const fn new(value: T, expires_at: Instant, source: Source) -> Self {
        Self {
            value,
            expires_at,
            source,
        }
    }

    pub const fn value(&self) -> &T {
        &self.value
    }

    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub const fn source(&self) -> Source {
        self.source
    }
}

/// How far a record set can be trusted, which is the ranking of RFC 2181 section 5.4.1. A set of a
/// lower rank never replaces one of a higher rank.
///
/// Ordered, so the comparison is the derive rather than a table. The order of the variants is the
/// rank, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// Everything else a reply carries: glue, and the addresses of a priming response. Never
    /// served to a client.
    Additional,
    /// The authority section of a reply from the parent zone, which is a referral's NS set.
    Parent,
    /// The authority section of a reply from the zone the set is about. The zone naming its own
    /// servers.
    Zone,
    /// The answer section of a reply with AA set. The zone speaking about a name it owns, which is
    /// the highest there is.
    Answer,
}

/// What this cut says about DNSSEC. Every value is `Unknown` in this phase, and phase 07 produces
/// the other two (ADR-009).
///
/// A closed enum rather than an optional record set, because "there are no DS records" and
/// "nobody looked" are different facts. A validator has to tell them apart, and an option cannot
/// hold the proof that goes with the first one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    /// Nobody looked yet.
    Unknown,
    /// The parent published DS records, with the signature over them.
    Signed { ds: RecordSet, signature: RecordSet },
    /// The parent proved there are no DS records, and this is that proof.
    ///
    /// A vector rather than one set. A proof can need an NSEC3 record, its signature, and a second
    /// pair for an opt-out span, so one record set cannot hold it. Phase 07 owns the shape, and
    /// this phase stores none.
    Unsigned { proof: Vec<RecordSet> },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Record, Ttl};
    use std::net::Ipv4Addr;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn known(record: Record<'static>, source: Source) -> Known<RecordSet> {
        Known::new(
            RecordSet::new(vec![record]).unwrap(),
            Instant::now(),
            source,
        )
    }

    fn servers(owner: &str, target: &str) -> Known<RecordSet> {
        let ttl = Ttl::new(300).unwrap();
        known(
            Record::new(name(owner), Class::IN, ttl, RData::Ns(name(target))),
            Source::Parent,
        )
    }

    fn address(owner: &str) -> Known<RecordSet> {
        let ttl = Ttl::new(300).unwrap();
        let rdata = RData::A(Ipv4Addr::new(192, 0, 2, 53));
        known(
            Record::new(name(owner), Class::IN, ttl, rdata),
            Source::Additional,
        )
    }

    #[test]
    fn a_delegation_holds_its_parts_together() {
        let delegation = Delegation::new(
            name("example.com"),
            servers("example.com", "ns1.example.com"),
            vec![address("ns1.example.com")],
        )
        .expect("one delegation");

        assert_eq!(delegation.signer(), &Signer::Unknown);
        let names: Vec<&Name<'static>> = delegation.server_names().collect();
        assert_eq!(names, [&name("ns1.example.com")]);
    }

    /// The NS set is owned by the apex, and an address belongs to a server the set names. A
    /// delegation built from parts that disagree is refused on its shape. Found by review.
    #[test]
    fn a_delegation_of_parts_that_disagree_is_refused() {
        let apex = name("example.com");
        let elsewhere = Delegation::new(
            apex.clone(),
            servers("bank.example", "ns1.example.com"),
            Vec::new(),
        );
        assert!(elsewhere.is_none(), "an NS set of another apex");

        let unnamed = Delegation::new(
            apex.clone(),
            servers("example.com", "ns1.example.com"),
            vec![address("www.example.com")],
        );
        assert!(
            unnamed.is_none(),
            "an address for a name nobody delegated to"
        );

        let not_ns = Delegation::new(apex.clone(), address("example.com"), Vec::new());
        assert!(not_ns.is_none(), "an address set in place of the NS set");

        let chaos = Record::new(
            name("example.com"),
            Class::CH,
            Ttl::new(300).unwrap(),
            RData::Ns(name("ns1.example.com")),
        );
        let other_class = Delegation::new(apex, known(chaos, Source::Parent), Vec::new());
        assert!(other_class.is_none(), "an NS set of another class");
    }

    /// The rank is the order RFC 2181 section 5.4.1 gives, so a comparison of two sources is the
    /// rule "a lower rank never replaces a higher one". The two authority-section ranks are apart,
    /// because only one of them is the zone speaking about its own servers.
    #[test]
    fn the_sources_rank_in_the_order_rfc_2181_gives() {
        assert!(Source::Additional < Source::Parent);
        assert!(Source::Parent < Source::Zone);
        assert!(Source::Zone < Source::Answer);
    }
}
