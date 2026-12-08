//! The SVCB records this node answers at `_dns.resolver.arpa`.
//!
//! A client that asks plain DNS for that name learns the encrypted endpoints of this server, and
//! can move to them ([RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462)). The records
//! depend on the listeners of the node and on the address a query arrived on, so they are built
//! here once per revision rather than held in a zone. A query copies them into its answer and does
//! no encoding work.

use std::borrow::Cow;
use std::net::IpAddr;

use dns_proto::{Class, Name, RData, Record, RecordType, ServiceBinding, SvcParam, Ttl};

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
    /// that `http_trust` lists is not offered it. HTTP/2, HTTP/3 or both, by its `alpn`.
    Doh,
    /// DNS over QUIC, priority 3.
    Doq,
}

impl Endpoint {
    /// The name of the transport, for a sentence of the health report.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dot => "DoT",
            Self::Doh => "DoH",
            Self::Doq => "DoQ",
        }
    }

    /// SvcPriority: lower is preferred (RFC 9460 section 2.4.1).
    const fn priority(self) -> u16 {
        match self {
            Self::Dot => 1,
            Self::Doh => 2,
            Self::Doq => 3,
        }
    }

    /// The port a client uses where the record names none (RFC 9461 section 4.2).
    const fn default_port(self) -> u16 {
        match self {
            Self::Dot | Self::Doq => DOT_PORT,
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
    /// The ports of `quic_listen` on this address.
    pub doq: Vec<u16>,
    /// The ports of `http3_listen` on this address.
    pub http3: Vec<u16>,
}

impl Listening {
    /// The `alpn` value of the record of `endpoint` at `port` (RFC 9461 section 4.1). A DoH record
    /// carries `h2` where `https_listen` holds the port and `h3` where `http3_listen` holds it, so
    /// one record carries both only where both lists hold the same address and port.
    fn alpn(&self, endpoint: Endpoint, port: u16) -> Vec<&'static [u8]> {
        match endpoint {
            Endpoint::Dot => vec![b"dot"],
            Endpoint::Doq => vec![b"doq"],
            Endpoint::Doh => {
                let mut ids: Vec<&'static [u8]> = Vec::new();
                if self.https.contains(&port) {
                    ids.push(b"h2");
                }
                if self.http3.contains(&port) {
                    ids.push(b"h3");
                }
                ids
            }
        }
    }
}

/// The records of one plain address: one per transport and port, on that same address alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    address: IpAddr,
    records: Vec<(Endpoint, Record<'static>)>,
    additional: Record<'static>,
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

    /// The A or AAAA record of the TargetName, with the address of the set, for the additional
    /// section (RFC 9462 section 4). A client that holds it prefers it over the hints (RFC 9460
    /// section 7.3), so a public record of the name does not send it to another address.
    pub fn additional(&self) -> &Record<'static> {
        &self.additional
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
                endpoints.extend(each.doq.iter().map(|port| (Endpoint::Doq, *port)));
                if template.is_some() {
                    endpoints.extend(
                        each.https
                            .iter()
                            .chain(&each.http3)
                            .map(|port| (Endpoint::Doh, *port)),
                    );
                }
                endpoints.sort_unstable();
                endpoints.dedup();
                let records: Vec<(Endpoint, Record<'static>)> = endpoints
                    .into_iter()
                    .filter_map(|(endpoint, port)| {
                        let alpn = each.alpn(endpoint, port);
                        record(
                            target,
                            each.address,
                            endpoint,
                            port,
                            alpn,
                            template.as_deref(),
                        )
                        .map(|made| (endpoint, made))
                    })
                    .collect();
                if records.is_empty() {
                    return None;
                }
                Some(Set {
                    address: each.address,
                    records,
                    additional: address_of(target, each.address)?,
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

    /// The designation with the set of `address` alone, or `None` where that address has no set.
    ///
    /// A client that follows the records can look up the TargetName again through its plain
    /// resolver, and use any address of that answer (RFC 9460 section 7.3). So the binary keeps
    /// the set of the one address that this node answers for the name, and a client lands where it
    /// asked.
    #[must_use]
    ///
    /// The address must be the address of the set as written. An IPv4 address written as IPv6 in a
    /// AAAA record does not select the IPv4 set, because the additional record would then give the
    /// name an A record that the local zones do not hold.
    pub fn keeping(&self, address: IpAddr) -> Option<Self> {
        let set = self.sets.iter().find(|set| set.address == address)?.clone();
        Some(Self { sets: vec![set] })
    }
}

/// The addresses the local zones of this node answer for `name`, A and AAAA together, with no
/// upstream asked. A public record of the name can give a WAN address, so nothing else is read. An
/// alias gives no address here: the answer is not one address of the name. A zone with a published
/// stop gives none either, because it answers SERVFAIL for the name. A copy gives its addresses as
/// it serves them, whatever its deadline: the designation is built once per revision, and its
/// answer reads the stop of the zone of the name at the clock of each query.
pub fn local_answer(zones: &zone::Zones, name: &Name<'_>) -> Vec<IpAddr> {
    let Some(zone) = zones.covering(name) else {
        return Vec::new();
    };
    if crate::stop::published_alone(zone) {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    for rtype in [RecordType::A, RecordType::AAAA] {
        let records: Vec<Record<'static>> = match zone.look_up(name, rtype) {
            zone::Found::Data(records) => records.to_vec(),
            zone::Found::Made(records) => records,
            _ => Vec::new(),
        };
        addresses.extend(records.iter().filter_map(|record| match record.rdata {
            RData::A(four) => Some(IpAddr::V4(four)),
            RData::Aaaa(six) => Some(IpAddr::V6(six)),
            _ => None,
        }));
    }
    addresses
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

/// One SVCB record: `target` at the priority of `endpoint`, with the keys of the designation.
/// `template` is the `dohpath` of a DoH record. `None` where the value cannot be built, which no
/// input of `node.toml` reaches.
fn record(
    target: &Name<'static>,
    address: IpAddr,
    endpoint: Endpoint,
    port: u16,
    alpn: Vec<&'static [u8]>,
    template: Option<&str>,
) -> Option<Record<'static>> {
    let mut params = vec![SvcParam::Alpn(
        alpn.into_iter().map(Cow::Borrowed).collect(),
    )];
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
    Some(Record {
        name: Name::from_text(OWNER)?,
        class: Class::IN,
        ttl: Ttl::new(TTL)?,
        rdata: RData::Svcb(binding.into_owned()),
    })
}

/// The A or AAAA record that gives `target` the address `address`.
fn address_of(target: &Name<'static>, address: IpAddr) -> Option<Record<'static>> {
    Some(Record {
        name: target.clone(),
        class: Class::IN,
        ttl: Ttl::new(TTL)?,
        rdata: match address {
            IpAddr::V4(four) => RData::A(four),
            IpAddr::V6(six) => RData::Aaaa(six),
        },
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

    /// The SVCB data of a record.
    fn binding(record: &Record<'static>) -> ServiceBinding<'static> {
        let RData::Svcb(binding) = &record.rdata else {
            panic!("an SVCB record");
        };
        binding.clone()
    }

    fn listening(address: IpAddr, dot: &[u16]) -> Listening {
        Listening {
            address,
            dot: dot.to_vec(),
            https: Vec::new(),
            doq: Vec::new(),
            http3: Vec::new(),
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

    /// The `alpn` and the ports of every record of the set at `address`, in order.
    fn shapes(designation: &Designation, address: IpAddr) -> Vec<(u16, Vec<Vec<u8>>, Option<u16>)> {
        designation
            .for_address(address)
            .expect("a set")
            .records()
            .iter()
            .map(|(_, record)| {
                let read = binding(record);
                let mut alpn = Vec::new();
                let mut port = None;
                for param in read.params() {
                    match param {
                        SvcParam::Alpn(ids) => alpn = ids.iter().map(|id| id.to_vec()).collect(),
                        SvcParam::Port(named) => port = Some(*named),
                        _ => {}
                    }
                }
                (read.priority(), alpn, port)
            })
            .collect()
    }

    /// A DoQ listener gives a record of priority 3 with `alpn=doq`, and no `port` at 853.
    #[test]
    fn a_doq_listener_gives_a_record_of_priority_three() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let each = Listening {
            doq: vec![853],
            ..listening(address, &[853])
        };
        let designation = Designation::new(&target(), &[each], "/dns-query");
        assert_eq!(
            shapes(&designation, address),
            [
                (1, vec![b"dot".to_vec()], None),
                (3, vec![b"doq".to_vec()], None)
            ]
        );
    }

    /// HTTPS and HTTP/3 on the same port give one record with `h2` and `h3`. Different ports give
    /// two records. HTTP/3 alone gives `h3` and no `h2`.
    #[test]
    fn https_and_http3_share_a_record_only_on_one_port() {
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let h2 = b"h2".to_vec();
        let h3 = b"h3".to_vec();
        let same = Listening {
            https: vec![443],
            http3: vec![443],
            ..listening(address, &[])
        };
        assert_eq!(
            shapes(&Designation::new(&target(), &[same], "/dns-query"), address),
            [(2, vec![h2.clone(), h3.clone()], None)]
        );
        let apart = Listening {
            https: vec![443],
            http3: vec![8443],
            ..listening(address, &[])
        };
        assert_eq!(
            shapes(
                &Designation::new(&target(), &[apart], "/dns-query"),
                address
            ),
            [(2, vec![h2], None), (2, vec![h3.clone()], Some(8443))]
        );
        let alone = Listening {
            http3: vec![443],
            ..listening(address, &[])
        };
        assert_eq!(
            shapes(
                &Designation::new(&target(), &[alone], "/dns-query"),
                address
            ),
            [(2, vec![h3], None)]
        );
    }

    /// HTTPS on one address and HTTP/3 on another give the first `h2` and no `h3`, because a set
    /// names the listeners of its own address alone.
    #[test]
    fn http3_on_another_address_is_not_in_the_set() {
        let first = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let second = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 3));
        let designation = Designation::new(
            &target(),
            &[
                Listening {
                    https: vec![443],
                    ..listening(first, &[])
                },
                Listening {
                    http3: vec![443],
                    ..listening(second, &[])
                },
            ],
            "/dns-query",
        );
        assert_eq!(
            shapes(&designation, first),
            [(2, vec![b"h2".to_vec()], None)]
        );
    }

    /// The additional record names the TargetName with the address of the set, A for IPv4 and
    /// AAAA for IPv6, for 300 seconds.
    #[test]
    fn the_additional_record_gives_the_target_the_address_of_the_set() {
        let four = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let six = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        let designation = Designation::new(
            &target(),
            &[listening(four, &[853]), listening(six, &[853])],
            "/dns-query",
        );
        let additional = designation.for_address(four).unwrap().additional();
        assert_eq!(additional.name, target());
        assert_eq!(additional.ttl, Ttl::new(300).unwrap());
        assert_eq!(additional.rdata, RData::A(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(
            designation.for_address(six).unwrap().additional().rdata,
            RData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2))
        );
    }

    /// A zone set with one zone of `home.arpa` that holds `lines`.
    fn zones_with(lines: &str) -> zone::Zones {
        let text =
            format!("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n{lines}");
        let one = zone::Zone::read(
            zone::ZoneId::new("home").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &text,
        )
        .unwrap();
        zone::Zones::new(vec![one], zone::Served::Locally).unwrap()
    }

    /// The local answer is the A and AAAA records of the name in the local zones, and nothing for
    /// an alias, a name no zone holds, or a name in a stopped zone.
    #[test]
    fn the_local_answer_reads_the_addresses_of_the_name() {
        let name = Name::from_text("dns.home.arpa").unwrap();
        let zones = zones_with("dns IN A 192.168.1.2\ndns IN AAAA 2001:db8::2\n");
        assert_eq!(
            local_answer(&zones, &name),
            [
                "192.168.1.2".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
        let alias = zones_with("dns IN CNAME nas\nnas IN A 192.168.1.2\n");
        assert!(local_answer(&alias, &name).is_empty());
        assert!(local_answer(&zones_with(""), &name).is_empty());
        let home = zone::ZoneId::new("home").unwrap();
        let stopped = zones.with_stopped(&[(home, std::sync::Arc::from("damaged"))]);
        assert!(local_answer(&stopped, &name).is_empty());
        assert!(local_answer(&zones, &Name::from_text("dns.example.net").unwrap()).is_empty());
    }

    /// The local answer of a copy reads the published stop alone: a copy past its deadline with no
    /// stop published gives its address, as one before its deadline does, and the published stop
    /// gives none. The answer of `_dns.resolver.arpa` judges the deadline at the clock of its
    /// query. Break: read the stop at a clock of the build in `local_answer`, and the copy past its
    /// cell gives no address.
    #[test]
    fn the_local_answer_of_a_copy_reads_the_published_stop_alone() {
        use crate::tests::expired::{Stop, stopped_as};
        let name = Name::from_text("dns.home.arpa").unwrap();
        let zones = zones_with("dns IN A 192.168.1.2\n");
        let stops = [(
            zone::ZoneId::new("home").unwrap(),
            std::sync::Arc::from("expired"),
        )];
        let address = ["192.168.1.2".parse::<IpAddr>().unwrap()];
        let (copy, cells) = stopped_as(&zones, &stops, Stop::Expired);
        assert_eq!(local_answer(&copy, &name), address, "past the cell");
        cells[0].set(std::time::SystemTime::now() + std::time::Duration::from_secs(1_000));
        assert_eq!(local_answer(&copy, &name), address, "before the cell");
        let (published, _) = stopped_as(&zones, &stops, Stop::Published);
        assert!(
            local_answer(&published, &name).is_empty(),
            "the published stop"
        );
    }

    /// Keeping one address gives its set alone, and an address with no set gives none.
    #[test]
    fn keeping_an_address_drops_the_other_sets() {
        let first = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let second = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 3));
        let designation = Designation::new(
            &target(),
            &[listening(first, &[853]), listening(second, &[853])],
            "/dns-query",
        );
        let kept = designation.keeping(first).unwrap();
        assert!(kept.for_address(first).is_some());
        assert!(kept.for_address(second).is_none());
        assert!(
            designation
                .keeping(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)))
                .is_none()
        );
        // The mapped form of the first address is another address here.
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped());
        assert!(designation.keeping(mapped).is_none());
    }
}
