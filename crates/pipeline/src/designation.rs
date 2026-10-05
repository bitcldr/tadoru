//! The SVCB records this node answers at `_dns.resolver.arpa`
//! (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
//!
//! A client that asks plain DNS for that name learns the encrypted endpoints of this server, and
//! can move to them ([RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)). The records
//! depend on the listeners of the node and on the address a query arrived on, so they are built
//! here once per revision rather than held in a zone. A query copies them into its answer and does
//! no encoding work.

use std::borrow::Cow;
use std::net::IpAddr;

use dns_proto::{
    Class, Name, RData, Record, RecordType, ServiceBinding, SvcParam, Ttl, UnknownRdata,
};

/// The lifetime of every record of a set. A client keeps the set this long, so a revision that
/// removes a listener reaches every client within five minutes, for one query per client in that
/// time.
pub const TTL: u32 = 300;

/// The default port of DoT and DoQ (RFC 9461 section 4.2). A record for this port carries no
/// `port` key.
const DOT_PORT: u16 = 853;

/// The owner of every record of a set.
const OWNER: &str = "_dns.resolver.arpa";

/// The transport of one record, which decides its priority and which clients it drops for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Endpoint {
    /// DNS over TLS, priority 1. A client that speaks DoT and DoQ takes DoT first, because DoT is
    /// the transport with the most clients today.
    Dot,
}

impl Endpoint {
    /// SvcPriority: lower is preferred (RFC 9460 section 2.4.1).
    const fn priority(self) -> u16 {
        match self {
            Self::Dot => 1,
        }
    }

    /// The `alpn` value of the record (RFC 9461 section 4.1).
    const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Dot => b"dot",
        }
    }
}

/// The encrypted listeners on one plain address, as the binary reads them from `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    /// The plain address. A query that arrives there gets the set of these listeners.
    pub address: IpAddr,
    /// The ports of `tls_listen` on this address.
    pub dot: Vec<u16>,
}

/// The records of one plain address: one per transport and port, on that same address alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    address: IpAddr,
    records: Vec<(Endpoint, Record<'static>)>,
}

impl Set {
    /// The plain address of the set.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// The records, each with its transport, in the order of their priority.
    pub fn records(&self) -> &[(Endpoint, Record<'static>)] {
        &self.records
    }
}

/// The sets of a node, one per plain address with an encrypted listener on it.
///
/// A set describes the encrypted listeners on its own address and on no other. An `arrived_on`
/// selector gives a client its group by the address it asked, so a record that sent the client to
/// another address of this host could give it another group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Designation {
    sets: Vec<Set>,
}

impl Designation {
    /// The sets for `target`, the `tls_server_name` of the node, from what each plain address has.
    /// An address with no encrypted listener has no set.
    pub fn new(target: &Name<'static>, listening: &[Listening]) -> Self {
        let sets = listening
            .iter()
            .filter_map(|each| {
                let mut endpoints: Vec<(Endpoint, u16)> =
                    each.dot.iter().map(|port| (Endpoint::Dot, *port)).collect();
                endpoints.sort_unstable();
                endpoints.dedup();
                let records: Vec<(Endpoint, Record<'static>)> = endpoints
                    .into_iter()
                    .filter_map(|(endpoint, port)| {
                        record(target, each.address, endpoint, port).map(|made| (endpoint, made))
                    })
                    .collect();
                (!records.is_empty()).then_some(Set {
                    address: each.address,
                    records,
                })
            })
            .collect();
        Self { sets }
    }

    /// The set of the plain address a query arrived on, where it has one.
    pub fn for_address(&self, address: IpAddr) -> Option<&Set> {
        let address = address.to_canonical();
        self.sets.iter().find(|set| set.address == address)
    }

    /// Every set, in the order of the plain addresses.
    pub fn sets(&self) -> &[Set] {
        &self.sets
    }
}

/// One SVCB record: `target` at `priority`, with the keys of the designation part of the feature
/// file. `None` where the value cannot be built, which no input of `node.toml` reaches.
fn record(
    target: &Name<'static>,
    address: IpAddr,
    endpoint: Endpoint,
    port: u16,
) -> Option<Record<'static>> {
    let mut params = vec![SvcParam::Alpn(vec![Cow::Borrowed(endpoint.alpn())])];
    if port != DOT_PORT {
        params.push(SvcParam::Port(port));
    }
    params.push(match address {
        IpAddr::V4(four) => SvcParam::Ipv4Hint(vec![four]),
        IpAddr::V6(six) => SvcParam::Ipv6Hint(vec![six]),
    });
    let binding = ServiceBinding::new(endpoint.priority(), target.clone(), params).ok()?;
    let mut data = Vec::new();
    binding.write(&mut data);
    let rdata = UnknownRdata::new(RecordType::SVCB, &data)?.into_owned();
    Some(Record {
        name: Name::from_text(OWNER)?,
        class: Class::IN,
        ttl: Ttl::new(TTL)?,
        rdata: RData::Unknown(rdata),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn target() -> Name<'static> {
        Name::from_text("dns.example.net").unwrap()
    }

    /// The SVCB data of a record, read back.
    fn binding(record: &Record<'static>) -> ServiceBinding<'static> {
        let RData::Unknown(data) = &record.rdata else {
            panic!("an SVCB record rides as unknown data");
        };
        assert_eq!(data.record_type(), RecordType::SVCB);
        ServiceBinding::parse(data.data()).unwrap().into_owned()
    }

    fn listening(address: IpAddr, dot: &[u16]) -> Listening {
        Listening {
            address,
            dot: dot.to_vec(),
        }
    }

    /// A DoT listener on the default port gives one record: priority 1, the target, `alpn=dot`,
    /// no `port`, and the address of the set as its hint.
    #[test]
    fn a_dot_listener_gives_one_record_with_each_key() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let designation = Designation::new(&target(), &[listening(address, &[853])]);
        let set = designation.for_address(address).expect("a set");
        let [(Endpoint::Dot, record)] = set.records() else {
            panic!("one DoT record: {:?}", set.records());
        };
        assert_eq!(record.name, Name::from_text("_dns.resolver.arpa").unwrap());
        assert_eq!(record.class, Class::IN);
        assert_eq!(record.ttl, Ttl::new(300).unwrap());
        let read = binding(record);
        assert_eq!(read.priority(), 1);
        assert_eq!(read.target(), &target());
        assert_eq!(
            read.params(),
            [
                SvcParam::Alpn(vec![Cow::Borrowed(b"dot".as_slice())]),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 168, 1, 2)]),
            ]
        );
    }

    /// A port that is not 853 is named, and an IPv6 address is an `ipv6hint`.
    #[test]
    fn another_port_and_an_ipv6_address_are_named() {
        let address = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let designation = Designation::new(&target(), &[listening(address, &[8853, 853])]);
        let set = designation.for_address(address).expect("a set");
        let params: Vec<Vec<SvcParam<'static>>> = set
            .records()
            .iter()
            .map(|(_, record)| binding(record).params().to_vec())
            .collect();
        let hint = SvcParam::Ipv6Hint(vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)]);
        let alpn = SvcParam::Alpn(vec![Cow::Borrowed(b"dot".as_slice())]);
        assert_eq!(
            params,
            [
                vec![alpn.clone(), hint.clone()],
                vec![alpn, SvcParam::Port(8853), hint],
            ]
        );
    }

    /// Two plain addresses and a DoT listener on one of them give one set. The other address has
    /// none, and a query there finds nothing.
    #[test]
    fn an_address_with_no_encrypted_listener_has_no_set() {
        let with = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let without = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 3));
        let designation = Designation::new(
            &target(),
            &[listening(with, &[853]), listening(without, &[])],
        );
        assert_eq!(designation.sets().len(), 1);
        assert!(designation.for_address(with).is_some());
        assert!(designation.for_address(without).is_none());
    }

    /// An IPv4 address that arrives in the mapped form finds the set of its IPv4 address.
    #[test]
    fn a_mapped_address_finds_its_set() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let designation = Designation::new(&target(), &[listening(address, &[853])]);
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped());
        assert!(designation.for_address(mapped).is_some());
    }
}
