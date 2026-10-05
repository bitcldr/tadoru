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

/// The default port of DoH (RFC 9461 section 4.2).
const DOH_PORT: u16 = 443;

/// The longest `http_path` that a DoH record carries, in octets.
pub const LONGEST_PATH: usize = 1000;

/// The owner of every record of a set.
const OWNER: &str = "_dns.resolver.arpa";

/// The transport of one record, which decides its priority and which clients it drops for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Endpoint {
    /// DNS over TLS, priority 1. A client that speaks DoT and DoQ takes DoT first, because DoT is
    /// the transport with the most clients today.
    Dot,
    /// DNS over HTTPS, priority 2. A client of this record sends no client header, so a sender
    /// that `http_trust` lists is not offered it.
    Doh,
}

impl Endpoint {
    /// SvcPriority: lower is preferred (RFC 9460 section 2.4.1).
    const fn priority(self) -> u16 {
        match self {
            Self::Dot => 1,
            Self::Doh => 2,
        }
    }

    /// The `alpn` value of the record (RFC 9461 section 4.1).
    const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Dot => b"dot",
            Self::Doh => b"h2",
        }
    }

    /// The port a client uses where the record names none (RFC 9461 section 4.2).
    const fn default_port(self) -> u16 {
        match self {
            Self::Dot => DOT_PORT,
            Self::Doh => DOH_PORT,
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
    /// The ports of `https_listen` on this address.
    pub https: Vec<u16>,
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
    ///
    /// `path` is the `http_path` of the DoH listeners. Where [`doh_template`] gives no template
    /// for it, no set holds a DoH record, and the DoT and DoQ records stay.
    pub fn new(target: &Name<'static>, listening: &[Listening], path: &str) -> Self {
        let template = doh_template(path);
        let sets = listening
            .iter()
            .filter_map(|each| {
                let mut endpoints: Vec<(Endpoint, u16)> =
                    each.dot.iter().map(|port| (Endpoint::Dot, *port)).collect();
                if template.is_some() {
                    endpoints.extend(each.https.iter().map(|port| (Endpoint::Doh, *port)));
                }
                endpoints.sort_unstable();
                endpoints.dedup();
                let records: Vec<(Endpoint, Record<'static>)> = endpoints
                    .into_iter()
                    .filter_map(|(endpoint, port)| {
                        record(target, each.address, endpoint, port, template.as_deref())
                            .map(|made| (endpoint, made))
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

/// The `dohpath` of a DoH record: `path` with `{?dns}` after it, or `None` where a client could
/// reach another path from it (RFC 9461 section 5).
///
/// A client expands the template by RFC 6570 section 3.2.1, and it can normalize the result by
/// RFC 3986 section 6.2.2. The DoH listener wants the exact path. So the path is `/` and segments
/// that `/` separates, of the unreserved characters of RFC 3986 section 2.3 alone, which expansion
/// and normalization copy unchanged. `%` is refused, because normalization decodes `%64` to `d`.
/// A path that starts with `//` names another host (RFC 3986 section 4.2), and a segment that is
/// `.` or `..` is removed from the path a client resolves (RFC 3986 section 5.2.4). A path longer
/// than [`LONGEST_PATH`] has no template either, so the record stays far inside the 65535 octets of
/// its data.
pub fn doh_template(path: &str) -> Option<String> {
    if path.len() > LONGEST_PATH {
        return None;
    }
    let rest = path.strip_prefix('/')?;
    if rest.starts_with('/') {
        return None;
    }
    let unreserved = |octet: u8| octet.is_ascii_alphanumeric() || b"-._~".contains(&octet);
    for segment in rest.split('/') {
        if segment == "." || segment == ".." || !segment.bytes().all(unreserved) {
            return None;
        }
    }
    Some(format!("{path}{{?dns}}"))
}

/// One SVCB record: `target` at the priority of `endpoint`, with the keys of the designation part
/// of the feature file. `template` is the `dohpath` of a DoH record. `None` where the value cannot
/// be built, which no input of `node.toml` reaches.
fn record(
    target: &Name<'static>,
    address: IpAddr,
    endpoint: Endpoint,
    port: u16,
    template: Option<&str>,
) -> Option<Record<'static>> {
    let mut params = vec![SvcParam::Alpn(vec![Cow::Borrowed(endpoint.alpn())])];
    if port != endpoint.default_port() {
        params.push(SvcParam::Port(port));
    }
    params.push(match address {
        IpAddr::V4(four) => SvcParam::Ipv4Hint(vec![four]),
        IpAddr::V6(six) => SvcParam::Ipv6Hint(vec![six]),
    });
    if endpoint == Endpoint::Doh {
        params.push(SvcParam::DohPath(Cow::Owned(template?.to_owned())));
    }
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
            https: Vec::new(),
        }
    }

    /// A DoT listener on the default port gives one record: priority 1, the target, `alpn=dot`,
    /// no `port`, and the address of the set as its hint.
    #[test]
    fn a_dot_listener_gives_one_record_with_each_key() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let designation = Designation::new(&target(), &[listening(address, &[853])], "/dns-query");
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
        let designation =
            Designation::new(&target(), &[listening(address, &[8853, 853])], "/dns-query");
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
            "/dns-query",
        );
        assert_eq!(designation.sets().len(), 1);
        assert!(designation.for_address(with).is_some());
        assert!(designation.for_address(without).is_none());
    }

    /// An IPv4 address that arrives in the mapped form finds the set of its IPv4 address.
    #[test]
    fn a_mapped_address_finds_its_set() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let designation = Designation::new(&target(), &[listening(address, &[853])], "/dns-query");
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped());
        assert!(designation.for_address(mapped).is_some());
    }

    /// A DoH listener gives a record of priority 2 with `alpn=h2` and the template of the path,
    /// after the DoT record. Port 443 is not named, and any other port is.
    #[test]
    fn a_doh_listener_gives_a_record_with_its_path() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let each = Listening {
            https: vec![443, 8443],
            ..listening(address, &[853])
        };
        let designation = Designation::new(&target(), &[each], "/dns-query");
        let set = designation.for_address(address).expect("a set");
        let read: Vec<(Endpoint, ServiceBinding<'static>)> = set
            .records()
            .iter()
            .map(|(endpoint, record)| (*endpoint, binding(record)))
            .collect();
        let endpoints: Vec<Endpoint> = read.iter().map(|(endpoint, _)| *endpoint).collect();
        assert_eq!(endpoints, [Endpoint::Dot, Endpoint::Doh, Endpoint::Doh]);
        let hint = SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 168, 1, 2)]);
        let h2 = SvcParam::Alpn(vec![Cow::Borrowed(b"h2".as_slice())]);
        let path = SvcParam::DohPath(Cow::Borrowed("/dns-query{?dns}"));
        assert_eq!(read[1].1.priority(), 2);
        assert_eq!(read[1].1.params(), [h2.clone(), hint.clone(), path.clone()]);
        assert_eq!(read[2].1.params(), [h2, SvcParam::Port(8443), hint, path]);
    }

    /// The paths whose template a client expands and normalizes to the same path.
    #[test]
    fn a_path_of_unreserved_segments_has_a_template() {
        for path in ["/dns-query", "/resolve", "/v1/dns", "/a~b_c.d", "/"] {
            assert_eq!(
                doh_template(path),
                Some(format!("{path}{{?dns}}")),
                "{path}"
            );
        }
    }

    /// A path a client could expand or normalize to another path has no template.
    #[test]
    fn a_path_a_client_could_change_has_no_template() {
        for path in [
            "/dns-{dns}",
            "/a|b",
            "/it's",
            "/résolve",
            "/a%zz",
            "/%64ns-query",
            "/a%7Eb",
            "/a!b",
            "/a;b",
            "/a:b",
            "/a@b",
            "//other.example/dns-query",
            "/./dns-query",
            "/a/../dns-query",
            "/a/.",
            "dns-query",
            "",
        ] {
            assert_eq!(doh_template(path), None, "{path}");
        }
        let longest = format!("/{}", "a".repeat(LONGEST_PATH - 1));
        assert!(doh_template(&longest).is_some());
        assert_eq!(
            doh_template(&format!("{longest}a")),
            None,
            "one octet too long"
        );
    }

    /// A path with no template gives no DoH record, and the DoT record stays.
    #[test]
    fn a_path_with_no_template_drops_the_doh_record_alone() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let each = Listening {
            https: vec![443],
            ..listening(address, &[853])
        };
        let designation = Designation::new(&target(), &[each], "/%64ns-query");
        let set = designation.for_address(address).expect("a set");
        let endpoints: Vec<Endpoint> = set
            .records()
            .iter()
            .map(|(endpoint, _)| *endpoint)
            .collect();
        assert_eq!(endpoints, [Endpoint::Dot]);
    }
}
