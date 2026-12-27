//! The addresses that a version of a zone holds for a name.

use std::net::IpAddr;

use dns_proto::{Name, RData, RecordType};

use crate::{Found, Zone};

impl Zone {
    /// The addresses that this version holds for `name`: its own records, those that a wildcard
    /// makes for it, and at or below a cut each record of the name, which is glue. An IPv4 address
    /// in the form of IPv6 comes as IPv4. A name outside the zone has none.
    pub fn addresses_at(&self, name: &Name<'_>) -> Vec<IpAddr> {
        let mut found = Vec::new();
        if !name.is_subdomain_of(self.apex()) {
            return found;
        }
        for rtype in [RecordType::A, RecordType::AAAA] {
            let made;
            let set: &[_] = match self.look_up(name, rtype) {
                Found::Data(set) => set,
                Found::Made(set) => {
                    made = set;
                    &made
                }
                // The name is in a zone below, and its addresses here are glue. The glue can stand
                // under another cut, so each record of the owner counts.
                Found::Referral(_) => {
                    made = self.held_at(name).cloned().collect();
                    &made
                }
                _ => continue,
            };
            found.extend(set.iter().filter_map(|record| match &record.rdata {
                RData::A(address) if rtype == RecordType::A => Some(IpAddr::V4(*address)),
                RData::Aaaa(address) if rtype == RecordType::AAAA => {
                    Some(IpAddr::V6(*address).to_canonical())
                }
                _ => None,
            }));
        }
        found
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;
    use crate::ZoneId;

    const TEXT: &str = "\
$TTL 300
@ SOA ns1 admin 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
ns1 AAAA ::ffff:192.0.2.2
*.host A 192.0.2.3
sub NS ns.sub
ns.sub AAAA 2001:db8::5
";

    /// Break: a wildcard, glue or a mapped address is left out, or a name outside the zone has one.
    #[test]
    fn a_name_has_the_addresses_that_the_version_gives_it() {
        let name = |text| Name::from_text(text).unwrap();
        let id = ZoneId::new("own").unwrap();
        let zone = Zone::read(id, name("example.test"), TEXT).unwrap();
        let of = |text| zone.addresses_at(&name(text));
        let four = |last| IpAddr::from([192, 0, 2, last]);
        assert_eq!(of("ns1.example.test"), [four(1), four(2)]);
        assert_eq!(of("a.host.example.test"), [four(3)]);
        let glue: Ipv6Addr = "2001:db8::5".parse().unwrap();
        assert_eq!(of("ns.sub.example.test"), [IpAddr::V6(glue)]);
        assert!(of("ns1.other.test").is_empty());
        assert!(of("none.example.test").is_empty());
    }
}
