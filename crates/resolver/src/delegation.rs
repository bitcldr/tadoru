//! What the walk learns about the shape of the namespace.
//!
//! A delegation is the set of servers for one zone, with the addresses known for them. It is
//! kept apart from the answer cache, because it is trusted differently and it is never served to
//! a client. See `docs/05-recursive-resolver/01-iterative-resolution.md`.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use ariadne_core::{Evidence, RecordSet};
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
    /// apex, and each address set has to be an A or AAAA set owned by a server the NS set names,
    /// with one set per name and type. Every set is class IN, because each class is a namespace
    /// of its own.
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
        // One set per name and type. Two A sets for one server are one set split in two, and each
        // set carries the owner name again, so splitting is how a delegation inside the counts
        // grows past the size the store allows. Found by review.
        let distinct = addresses.iter().enumerate().all(|(index, known)| {
            addresses[..index].iter().all(|earlier| {
                earlier.value().name() != known.value().name()
                    || earlier.value().rtype() != known.value().rtype()
            })
        });
        if !addressed || !distinct {
            return None;
        }
        Some(Self {
            apex,
            servers,
            addresses,
            signer: Signer::Unknown,
        })
    }

    /// The same delegation with what the parent's reply said about signing at this cut, or `None`
    /// where a DS set is not the DS set of this apex. The reader is the one caller that fills it.
    pub(crate) fn with_signer(self, signer: Signer) -> Option<Self> {
        if let Signer::Signed { ds } = &signer {
            let set = ds.value();
            if set.class() != Class::IN || set.rtype() != RecordType::DS || *set.name() != self.apex
            {
                return None;
            }
        }
        Some(Self { signer, ..self })
    }

    /// The same delegation, with nothing known about signing at the cut.
    pub(crate) fn without_signer(self) -> Self {
        Self {
            signer: Signer::Unknown,
            ..self
        }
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

    /// How many addresses the delegation holds for one server, over both families.
    pub(crate) fn addresses_of(&self, server: &Name<'_>) -> usize {
        self.addresses
            .iter()
            .filter(|known| known.value().name() == server)
            .map(|known| known.value().count())
            .sum()
    }

    /// Take what `incoming` knows, wherever it outranks what this holds.
    ///
    /// The rule of RFC 2181 section 5.4.1, one set at a time. A set of a lower rank never replaces
    /// one of a higher rank, so a referral from the parent cannot overwrite the NS set the zone gave
    /// about itself, and glue cannot overwrite an address a zone answered with. A set of the same
    /// rank replaces the one held, because it is the newer copy of the same thing. A set that died
    /// is replaced by anything, because a dead set of a high rank is still dead.
    ///
    /// An address for a server the resulting NS set does not name goes. A new NS set can drop a
    /// server, and its address is then a record about a name nobody delegated to. An `incoming` of
    /// another apex changes nothing, because it describes another zone.
    pub(crate) fn absorb(&mut self, incoming: Self, now: Instant) {
        if incoming.apex != self.apex {
            return;
        }
        // A set that arrived dead replaces nothing. It is for the resolution that read it, and a
        // dead set of the same rank would otherwise replace a live one. Found by review.
        if incoming.servers.expires_at > now && outranks(&incoming.servers, &self.servers, now) {
            self.servers = incoming.servers;
        }
        for address in incoming.addresses {
            self.take_address(address, now);
        }
        // A DS set comes only from the parent, so every copy has one rank, and the newer copy of
        // the evidence wins. `Unknown` says nothing, so it replaces nothing.
        if incoming.signer.live(now) != Signer::Unknown {
            self.signer = incoming.signer;
        }
        let servers = self.servers.value();
        self.addresses.retain(|known| {
            servers
                .rdata()
                .iter()
                .any(|rdata| matches!(rdata, RData::Ns(target) if target == known.value().name()))
        });
    }

    /// Take one address set by the ranking rule, where it outranks what this holds for its name and
    /// type. A set that arrived dead replaces nothing. The caller holds the rule about whose
    /// address it is.
    pub(crate) fn take_address(&mut self, address: Known<RecordSet>, now: Instant) {
        if address.expires_at <= now {
            return;
        }
        let held = self.addresses.iter_mut().find(|held| {
            held.value().name() == address.value().name()
                && held.value().rtype() == address.value().rtype()
        });
        match held {
            Some(held) if outranks(&address, held, now) => *held = address,
            Some(_) => {}
            None => self.addresses.push(address),
        }
    }

    /// Whether the NS set names `server`.
    pub(crate) fn names(&self, server: &Name<'_>) -> bool {
        self.server_names().any(|name| name == server)
    }

    /// The same delegation with every dead address set left out, or `None` where it cannot be used.
    ///
    /// A delegation whose NS set died is not used. Neither is one whose servers are all inside the
    /// zone with no live address among them: such an address can only come from the zone itself,
    /// and reaching the zone needs one. So the walk goes back to the parent, which answers with a
    /// fresh referral and fresh glue. A server named outside the zone is resolved by name, so a
    /// delegation that names one is still usable with no address at all.
    ///
    /// An address the walk never sends to does not count, which is [`sendable`]. The store and the
    /// walk then agree on what is usable. Review found a delegation whose only glue was loopback
    /// held as usable, with no server the walk would ask.
    pub(crate) fn live(&self, now: Instant) -> Option<Self> {
        if self.servers.expires_at <= now {
            return None;
        }
        let addresses: Vec<Known<RecordSet>> = self
            .addresses
            .iter()
            .filter(|known| known.expires_at > now)
            .cloned()
            .collect();
        let reachable_by_name = self
            .server_names()
            .any(|server| !server.is_subdomain_of(&self.apex));
        let reachable_by_address = addresses
            .iter()
            .flat_map(|known| known.value.rdata())
            .any(|rdata| address_of(rdata).is_some_and(sendable));
        if !reachable_by_address && !reachable_by_name {
            return None;
        }
        Some(Self {
            apex: self.apex.clone(),
            servers: self.servers.clone(),
            addresses,
            signer: self.signer.live(now),
        })
    }

    /// Bytes this delegation owns, for the store's memory bound.
    pub(crate) fn heap_size(&self) -> usize {
        self.apex.wire_len()
            + self.servers.value.heap_size()
            + self.addresses.capacity() * size_of::<Known<RecordSet>>()
            + self
                .addresses
                .iter()
                .map(|known| known.value.heap_size())
                .sum::<usize>()
            + self.signer.heap_size()
    }
}

impl Signer {
    /// The bytes the DS evidence owns, so the store's budget counts a proof as it counts glue.
    pub(crate) fn heap_size(&self) -> usize {
        match self {
            Self::Unknown => 0,
            Self::Signed { ds } => ds.value().heap_size(),
            Self::Unsigned { evidence } => evidence.value().heap_size(),
        }
    }
}

/// The address an A or AAAA payload holds, in its canonical form: an IPv4 address that arrived in
/// its IPv6 form is IPv4 again, so the walk sends it from an IPv4 socket.
pub(crate) fn address_of(rdata: &RData<'_>) -> Option<IpAddr> {
    match rdata {
        RData::A(address) => Some(IpAddr::V4(*address)),
        RData::Aaaa(address) => Some(IpAddr::V6(*address).to_canonical()),
        _ => None,
    }
}

/// Whether the walk sends a query to `address`: a host somewhere on a network. The rule is in
/// `ariadne_core::destination`, because the configuration reader holds a root hint to it as well.
pub(crate) fn sendable(address: IpAddr) -> bool {
    ariadne_core::destination::sendable(address)
}

/// Whether `incoming` replaces `held` under the ranking of RFC 2181 section 5.4.1.
fn outranks<T>(incoming: &Known<T>, held: &Known<T>, now: Instant) -> bool {
    held.expires_at <= now || incoming.source >= held.source
}

/// One value, with how far it is trusted and when it dies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known<T> {
    value: T,
    expires_at: Instant,
    source: Source,
}

impl<T> Known<T> {
    /// A value that dies at `expires_at`, an end the caller works out. A DS set ends at the
    /// original TTL of its signatures where that is shorter. Evidence ends with the first of its
    /// sets. Each end in the walk is no later than the arrival plus the TTL, so the age of the
    /// root's NS set can only come early. A record set whose end is its TTL takes
    /// [`Known::arrived`] instead.
    ///
    /// Private to the crate, because an end past the TTL starts a refresh with each root lookup, and
    /// a caller outside the walk cannot see that rule.
    pub(crate) const fn new(value: T, expires_at: Instant, source: Source) -> Self {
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

impl Known<RecordSet> {
    /// A set that arrived at `at` and dies when its TTL runs out.
    ///
    /// The end comes from the TTL here, so a caller cannot move one and not the other. The age of
    /// the root's NS set reads the TTL as its life, and an end apart from it once started a refresh
    /// with each root lookup. A lifetime past what the clock can hold dies at once rather than
    /// never. That is the safe reading, and no TTL a zone can publish reaches it on a clock that
    /// counts from boot.
    pub fn arrived(set: RecordSet, at: Instant, source: Source) -> Self {
        let expires_at = at
            .checked_add(Duration::from_secs(u64::from(set.ttl().seconds())))
            .unwrap_or(at);
        Self::new(set, expires_at, source)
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

/// What this cut says about DNSSEC (ADR-009). The reader of a referral fills it from the authority
/// section, which carries the child's DS set or the proof that it has none now that every walk query
/// carries DO (`07-dnssec-validation/01-chain-of-trust.md`).
///
/// A closed enum rather than an optional record set, because "there are no DS records" and
/// "nobody looked" are different facts. A validator has to tell them apart, and an option cannot
/// hold the proof that goes with the first one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    /// Nobody looked yet, or what was learned died. The chase asks for the DS set.
    Unknown,
    /// The parent published DS records for the child, with their signatures inside the set, and
    /// with the set's own lifetime. A DS set often lives an hour while its NS set lives two days.
    Signed { ds: Known<RecordSet> },
    /// The parent's records that deny a DS set, whose check is not done yet
    /// (`07-dnssec-validation/03-denial-of-existence.md`). Named `evidence` and not `proof`,
    /// because `Proof` there is a result that passed. Several sets can be needed: an NSEC3 match
    /// and a second record for an opt-out span.
    Unsigned { evidence: Known<Evidence> },
}

impl Signer {
    /// This signer, or `Unknown` where what it holds died at `now`. Evidence, not a conclusion:
    /// nothing trusts it until a chase checks it with the parent's keys.
    pub(crate) fn live(&self, now: Instant) -> Self {
        let expires_at = match self {
            Self::Unknown => return Self::Unknown,
            Self::Signed { ds } => ds.expires_at(),
            Self::Unsigned { evidence } => evidence.expires_at(),
        };
        match expires_at > now {
            true => self.clone(),
            false => Self::Unknown,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Record, Ttl};
    use std::net::Ipv4Addr;
    use std::time::Duration;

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

        let split = Delegation::new(
            apex.clone(),
            servers("example.com", "ns1.example.com"),
            vec![address("ns1.example.com"), address("ns1.example.com")],
        );
        assert!(split.is_none(), "two A sets for one server");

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

    /// A set that arrived dead replaces nothing, whatever its rank. It is for the resolution that
    /// read it.
    #[test]
    fn a_set_that_arrived_dead_replaces_nothing() {
        let now = Instant::now();
        let mut held = Delegation::new(
            name("example.com"),
            servers("example.com", "ns1.example.com"),
            vec![address("ns1.example.com")],
        )
        .unwrap();
        let live = Known::new(
            held.addresses()[0].value().clone(),
            now + std::time::Duration::from_secs(60),
            Source::Additional,
        );
        held.addresses = vec![live.clone()];
        held.servers.expires_at = now + std::time::Duration::from_secs(60);
        let dead = Delegation::new(
            name("example.com"),
            Known::new(held.servers().value().clone(), now, Source::Answer),
            vec![Known::new(live.value().clone(), now, Source::Answer)],
        )
        .unwrap();

        held.absorb(dead, now);

        assert_eq!(held.servers().source(), Source::Parent);
        assert_eq!(held.addresses(), [live]);
    }

    /// The rank is the order RFC 2181 section 5.4.1 gives, so a comparison of two sources is the
    /// rule "a lower rank never replaces a higher one". The two authority-section ranks are apart,
    /// because only one of them is the zone speaking about its own servers.
    fn ds_set(owner: &str) -> RecordSet {
        let ds = dns_proto::Ds::new(
            1,
            dns_proto::Algorithm::ED25519,
            dns_proto::DigestType::SHA256,
            vec![7; 32],
        );
        RecordSet::new(vec![Record::new(
            name(owner),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Ds(ds),
        )])
        .unwrap()
    }

    fn delegation() -> Delegation {
        Delegation::new(
            name("example.com"),
            servers("example.com", "ns.example.net"),
            vec![],
        )
        .unwrap()
    }

    /// A DS set is the child's own or none: another owner, or another type, is refused.
    #[test]
    fn a_signer_holds_the_ds_set_of_its_apex() {
        let now = Instant::now();
        let signed = |set: RecordSet| Signer::Signed {
            ds: Known::new(set, now + Duration::from_secs(60), Source::Parent),
        };
        assert!(
            delegation()
                .with_signer(signed(ds_set("example.com")))
                .is_some()
        );
        assert!(
            delegation()
                .with_signer(signed(ds_set("example.org")))
                .is_none()
        );
        let not_ds = RecordSet::new(vec![Record::new(
            name("example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        )])
        .unwrap();
        assert!(delegation().with_signer(signed(not_ds)).is_none());
    }

    /// A DS set dies before its NS set, and the delegation then reads as unsigned-unknown, so the
    /// chase asks again. A merge takes a signer that says something, and keeps one over `Unknown`.
    #[test]
    fn a_signer_has_its_own_lifetime() {
        let now = Instant::now();
        let minute = Duration::from_secs(60);
        let signed = Signer::Signed {
            ds: Known::new(ds_set("example.com"), now + minute, Source::Parent),
        };
        let held = delegation().with_signer(signed.clone()).unwrap();
        assert_eq!(held.live(now).unwrap().signer(), &signed);
        let later = now + minute + minute;
        assert_eq!(signed.live(later), Signer::Unknown);

        let mut merged = delegation();
        merged.absorb(held.clone(), now);
        assert_eq!(merged.signer(), &signed, "an incoming signer is taken");
        merged.absorb(delegation(), now);
        assert_eq!(merged.signer(), &signed, "Unknown replaces nothing");
    }

    #[test]
    fn the_sources_rank_in_the_order_rfc_2181_gives() {
        assert!(Source::Additional < Source::Parent);
        assert!(Source::Parent < Source::Zone);
        assert!(Source::Zone < Source::Answer);
    }

    #[test]
    fn a_set_that_arrived_dies_when_its_ttl_runs_out() {
        let now = Instant::now();
        let set = servers("example.com", "ns.example.com").value().clone();
        let known = Known::arrived(set.clone(), now, Source::Zone);
        assert_eq!(known.expires_at(), now + Duration::from_secs(300));
        assert_eq!(known.value(), &set);
        assert_eq!(known.source(), Source::Zone);

        let lowered = set.clone().with_ttl(Ttl::new(30).unwrap());
        let known = Known::arrived(lowered, now, Source::Zone);
        assert_eq!(
            known.expires_at(),
            now + Duration::from_secs(30),
            "the end follows the TTL"
        );

        let dead = set.with_ttl(Ttl::new(0).unwrap());
        let known = Known::arrived(dead, now, Source::Zone);
        assert_eq!(known.expires_at(), now, "a TTL of zero dies as it arrives");
    }
}
