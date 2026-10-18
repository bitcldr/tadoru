//! The binary's end of the wait for the name servers of a DNS-01 record (step 3 of
//! `09-authoritative-zones/09-acme-dns01.md`): the name servers of a zone with their addresses.
//!
//! The names of the NS set at the apex resolve through the internal path of the flattening task,
//! [`pipeline::DnsService::flatten_lookup`], as the server itself. Such a lookup writes no row of
//! the query log and counts as no client's query. The addresses of `acme_dns01_skip` stay out.

use std::net::IpAddr;
use std::sync::Arc;

use acme::run::{Dns01NameServers, NameServer};
use dns_proto::{Name, RData, Rcode, RecordType};
use pipeline::{DnsService, Lookup};

/// The name servers of a zone, from the configuration that runs and through `service`.
pub(crate) fn name_servers(service: DnsService, live: Arc<config::Live>) -> Dns01NameServers {
    Arc::new(move |zone: &str| {
        let (service, live, zone) = (service.clone(), Arc::clone(&live), zone.to_owned());
        Box::pin(async move {
            let snapshot = live.snapshot();
            let skip: Vec<IpAddr> = match snapshot.node.acme().map(config::Acme::challenge) {
                Some(config::AcmeChallenge::Dns01 { skip }) => skip.clone(),
                _ => Vec::new(),
            };
            servers_of(&service, &snapshot.zones, &zone, &skip).await
        })
    })
}

/// [`name_servers`] for the zone of id `zone` in `zones`, without the addresses of `skip`.
async fn servers_of(
    service: &DnsService,
    zones: &zone::Zones,
    zone: &str,
    skip: &[IpAddr],
) -> Result<Vec<NameServer>, String> {
    let Some(held) = zones
        .iter()
        .find(|held| held.origin() == zone::Origin::Operator && held.id().as_str() == zone)
    else {
        return Err(format!("zone {zone} is not one this server holds"));
    };
    let names: Vec<Name<'static>> = match held.look_up(held.apex(), RecordType::NS) {
        zone::Found::Data(set) => set
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Ns(name) => Some(name.clone().into_owned()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    if names.is_empty() {
        return Err(format!("zone {zone} holds no NS set at its apex"));
    }
    let mut servers = Vec::new();
    for name in names {
        let mut addresses = Vec::new();
        for qtype in [RecordType::A, RecordType::AAAA] {
            match service.flatten_lookup(&name, qtype).await {
                Lookup::Skipped => {
                    return Err(format!(
                        "the server has no place for background work, so {name} was not looked up"
                    ));
                }
                Lookup::Answered {
                    rcode: Rcode::NOERROR,
                    answers,
                    ..
                } => addresses.extend(answers.iter().filter_map(|record| match record.rdata {
                    RData::A(address) => Some(IpAddr::V4(address)),
                    // An IPv4 address mapped into IPv6 is that IPv4 address, as the skip list
                    // writes it.
                    RData::Aaaa(address) => Some(IpAddr::V6(address).to_canonical()),
                    _ => None,
                })),
                Lookup::Answered { .. } => {}
            }
        }
        if addresses.is_empty() {
            return Err(format!(
                "the name server {name} of zone {zone} has no address"
            ));
        }
        addresses.retain(|address| !skip.contains(address));
        let mut seen = std::collections::HashSet::new();
        addresses.retain(|address| seen.insert(*address));
        servers.push(NameServer {
            name: name.to_string(),
            addresses,
        });
    }
    Ok(servers)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use dns_proto::{Class, Message, Opcode, Question};
    use pipeline::{QueryContext, Relays, Response, Transport};
    use std::net::{Ipv4Addr, SocketAddr};

    /// The zone `example.test`, whose NS set names two servers in it, `ns` with an IPv4 address
    /// and `ns2` with one of each family.
    fn zones() -> Arc<zone::Zones> {
        zones_of(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             @ IN NS ns2\nns IN A 192.0.2.1\nns2 IN A 192.0.2.2\nns2 IN AAAA 2001:db8::2\n",
        )
    }

    /// The zone `example.test` with the records of `text`.
    fn zones_of(text: &str) -> Arc<zone::Zones> {
        let zone = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            Name::from_text("example.test").unwrap(),
            text,
        )
        .unwrap();
        Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap())
    }

    /// A query of a client on the loopback, as a transport sends it.
    async fn ask(service: &DnsService, name: &str) {
        let question = Question {
            name: Name::from_text(name).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let mut query = Message::query(7, Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = QueryContext {
            client: SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)),
            arrived_on: SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            transport: Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let mut out = Vec::new();
        assert_eq!(
            service.handle(&bytes, context, &mut out).await,
            Response::Answered
        );
    }

    /// The rows of the query log, once the writer took them.
    fn rows(store: &state::TelemetryStore) -> usize {
        store
            .reader()
            .unwrap()
            .between(0, i64::MAX, None, 100)
            .unwrap()
            .rows
            .len()
    }

    /// The name servers of a zone come from its NS set, with the addresses that the server finds
    /// for itself, less those of `acme_dns01_skip`. Those lookups leave no row in the query log,
    /// where a client's query leaves one.
    #[tokio::test]
    async fn the_name_servers_come_from_the_ns_set_and_leave_no_row() {
        let dir = tempfile::tempdir().unwrap();
        let retention = state::telemetry::Retention::default();
        let telemetry = state::TelemetryStore::open(dir.path(), retention).unwrap();
        telemetry.store.reload(retention, true, true);
        let zones = zones();
        let service = DnsService::new()
            .with_zones(Arc::clone(&zones))
            .with_query_log(telemetry.log.clone());
        let skip = [IpAddr::from([192, 0, 2, 2])];
        let servers = servers_of(&service, &zones, "example-test", &skip)
            .await
            .unwrap();
        assert_eq!(
            servers,
            [
                NameServer {
                    name: String::from("ns.example.test."),
                    addresses: vec![IpAddr::from([192, 0, 2, 1])],
                },
                NameServer {
                    name: String::from("ns2.example.test."),
                    addresses: vec!["2001:db8::2".parse().unwrap()],
                },
            ]
        );
        let unknown = servers_of(&service, &zones, "other-zone", &[]).await;
        assert!(unknown.is_err());
        ask(&service, "ns.example.test").await;
        let mut seen = 0;
        for _ in 0..40 {
            seen = rows(&telemetry.store);
            if seen > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert_eq!(
            (seen, rows(&telemetry.store)),
            (1, 1),
            "the client's row alone"
        );
    }

    /// The node settings that `text` gives, read as a start reads `node.toml`.
    fn node_of(text: &str) -> config::Node {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, text).unwrap();
        config::Node::read(&path).unwrap()
    }

    /// An IPv4 address that a name server has as an IPv4 address mapped into IPv6 is that IPv4
    /// address: `acme_dns01_skip` leaves it out in either spelling, and a server that has it both
    /// ways is asked once.
    #[tokio::test]
    async fn a_mapped_address_is_its_ipv4_address() {
        let zones = zones_of(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN NS ns2\n\
             ns IN A 192.0.2.1\nns IN AAAA ::ffff:192.0.2.1\nns2 IN AAAA ::ffff:192.0.2.2\n\
             ns2 IN A 192.0.2.3\n",
        );
        let service = DnsService::new().with_zones(Arc::clone(&zones));
        for spelling in ["192.0.2.2", "::ffff:192.0.2.2"] {
            let node = node_of(&format!(
                "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n\
                 acme_dns01_skip = [\"{spelling}\"]\n"
            ));
            let Some(config::AcmeChallenge::Dns01 { skip }) =
                node.acme().map(config::Acme::challenge)
            else {
                panic!("no dns-01 in {spelling}");
            };
            let servers = servers_of(&service, &zones, "example-test", skip)
                .await
                .unwrap();
            let addresses: Vec<Vec<IpAddr>> =
                servers.into_iter().map(|server| server.addresses).collect();
            assert_eq!(
                addresses,
                [
                    vec![IpAddr::from([192, 0, 2, 1])],
                    vec![IpAddr::from([192, 0, 2, 3])]
                ],
                "{spelling}"
            );
        }
    }
}
