//! The server's end of the wait for the name servers of a DNS-01 record: the name servers of a zone
//! with their addresses, and the probe of one address.
//!
//! The names of the NS set at the apex resolve through the internal path of the flattening task,
//! [`pipeline::DnsService::flatten_lookup`], as the server itself. Such a lookup writes no row of
//! the query log and counts as no client's query. The addresses of `acme_dns01_skip` stay out. A
//! probe asks one address with RD clear through an upstream client with the outbound rules of the
//! revision that runs, over UDP and over TCP after a truncated answer. It passes on an answer
//! with AA set that holds what the wait expects, in class IN.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use std::future::Future;
use std::pin::Pin;

use acme::run::{Dns01NameServers, Dns01NameServersError, Dns01Probe, Expect, NameServer, Probed};
use dns_proto::{Class, Name, Question, RData, Rcode, RecordType};
use pipeline::{DnsService, Lookup};
use resolver::client::{OnMismatch, UpstreamClient};
use resolver::request::{Recursion, Request};
use resolver::upstream::{UpstreamAddress, UpstreamProtocol};

/// How long one probe waits for its answer, over UDP and TCP together.
const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(4);

/// The name servers of a zone, from the configuration that runs and through `service`.
pub(crate) fn name_servers(service: DnsService, live: Arc<settings::Live>) -> Arc<NameServers> {
    Arc::new(NameServers { service, live })
}

/// The name servers of the zones of the configuration that runs, looked up through `service`.
pub(crate) struct NameServers {
    service: DnsService,
    live: Arc<settings::Live>,
}

impl Dns01NameServers for NameServers {
    fn name_servers(
        &self,
        zone: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<NameServer>, Dns01NameServersError>> + Send>> {
        let (service, live, zone) = (
            self.service.clone(),
            Arc::clone(&self.live),
            zone.to_owned(),
        );
        Box::pin(async move {
            let snapshot = live.snapshot();
            let skip: Vec<IpAddr> = match snapshot.node.acme().map(settings::Acme::challenge) {
                Some(settings::AcmeChallenge::Dns01 { skip }) => skip.clone(),
                _ => Vec::new(),
            };
            servers_of(&service, &snapshot.zones, &zone, &skip).await
        })
    }
}

/// [`name_servers`] for the zone of id `zone` in `zones`, without the addresses of `skip`.
async fn servers_of(
    service: &DnsService,
    zones: &zone::Zones,
    zone: &str,
    skip: &[IpAddr],
) -> Result<Vec<NameServer>, Dns01NameServersError> {
    let Some(held) = zones
        .iter()
        .find(|held| held.origin() == zone::Origin::Operator && held.id().as_str() == zone)
    else {
        return Err(Dns01NameServersError::NotHeld {
            zone: zone.to_owned(),
        });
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
        return Err(Dns01NameServersError::NoNsSet {
            zone: zone.to_owned(),
        });
    }
    let mut servers = Vec::new();
    for name in names {
        let mut addresses = Vec::new();
        for qtype in [RecordType::A, RecordType::AAAA] {
            match service.flatten_lookup(&name, qtype).await {
                Lookup::Skipped => {
                    return Err(Dns01NameServersError::NoRoom {
                        name: name.to_string(),
                    });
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
            return Err(Dns01NameServersError::NoAddress {
                name: name.to_string(),
                zone: zone.to_owned(),
            });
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

/// What the probes share with the other clients of the run: the servers known to rewrite the case
/// of a name, and the budget of sockets that every query of the run counts against.
#[derive(Clone, Default)]
pub struct Shared {
    pub marks: Arc<resolver::CaseMarks>,
    pub sockets: resolver::SocketBudget,
}

/// The probe of one address on `port`, 53 where the server runs, through a client with the
/// outbound rules of the revision that runs when the probe goes, and with `shared`.
pub(crate) fn probe(live: Arc<settings::Live>, shared: Shared, port: u16) -> Arc<dyn Dns01Probe> {
    Arc::new(probe_with(
        move || {
            let snapshot = live.snapshot();
            client_of(&snapshot.server, &snapshot.node, &shared)
        },
        port,
    ))
}

/// The probe of one address on `port` through the client that `client` makes for it.
fn probe_with<C>(client: C, port: u16) -> Probing<C>
where
    C: Fn() -> UpstreamClient + Send + Sync + 'static,
{
    Probing { client, port }
}

/// The probe of one address on `port`, through a client that `client` makes for each probe.
struct Probing<C> {
    client: C,
    port: u16,
}

impl<C> Dns01Probe for Probing<C>
where
    C: Fn() -> UpstreamClient + Send + Sync + 'static,
{
    fn probe(
        &self,
        address: IpAddr,
        expect: Expect,
    ) -> Pin<Box<dyn Future<Output = Probed> + Send>> {
        let (client, port) = ((self.client)(), self.port);
        Box::pin(async move { probe_one(&client, SocketAddr::new(address, port), &expect).await })
    }
}

/// A client with the outbound rules of `node` and the case of `server`, as the binary builds the
/// clients of the resolver: the size that each query offers (`edns_upstream_payload`), the source
/// ports it never uses, the addresses it sends from, the budget of sockets of the run, and the
/// random case of each name where `server.toml` asks for it, with the marks of `shared`.
fn client_of(server: &settings::Server, node: &settings::Node, shared: &Shared) -> UpstreamClient {
    let client = UpstreamClient::new()
        .with_payload_size(server.edns_upstream_payload())
        .with_excluded_ports(node.exclude_ports())
        .with_sources(node.outbound_addresses())
        .with_budget(shared.sockets.clone());
    match server.case_randomization() {
        true => client.with_case_marks(Arc::clone(&shared.marks)),
        false => client,
    }
}

/// Ask `address` what `expect` names, with RD clear, and say how it answered.
async fn probe_one(client: &UpstreamClient, address: SocketAddr, expect: &Expect) -> Probed {
    let (owner, qtype) = match expect {
        Expect::Txt { owner, .. } => (owner, RecordType::TXT),
        Expect::Cname { owner, .. } => (owner, RecordType::CNAME),
    };
    let Some(name) = Name::from_text(owner) else {
        return Probed::Wrong(format!("{owner:?} is not a name"));
    };
    let request = Request::new(Question {
        name,
        qtype,
        qclass: Class::IN,
    });
    let deadline = tokio::time::Instant::now() + PROBE_DEADLINE;
    let exchange = client
        .exchange(
            resolver::Ask {
                request: &request,
                protocol: UpstreamProtocol::Udp,
                address: &UpstreamAddress::plain(address),
                deadline,
                recursion: Recursion::Clear,
                on_mismatch: OnMismatch::Escalate,
            },
            // One question to the server, once.
            resolver::Allowance::FULL,
        )
        .await;
    match exchange.reply {
        Ok(reply) => checked(&reply, expect),
        Err(error) => Probed::NoAnswer(error.to_string()),
    }
}

/// Whether `reply` holds what `expect` names, with AA set.
fn checked(reply: &dns_proto::Message<'_>, expect: &Expect) -> Probed {
    if !reply.flags.authoritative() {
        return Probed::Wrong(String::from(
            "the answer has no AA bit, so it comes from a resolver rather than from the zone",
        ));
    }
    if reply.rcode() != Rcode::NOERROR {
        return Probed::Wrong(format!("the answer is {}", reply.rcode()));
    }
    let same =
        |name: &Name<'_>, text: &str| Name::from_text(text).is_some_and(|other| *name == other);
    let found = reply
        .answers
        .iter()
        .filter(|record| record.class == Class::IN)
        .any(|record| match (expect, &record.rdata) {
            // A TXT record holds its value as one string or split into several, so the strings
            // are read as one.
            (Expect::Txt { owner, value }, RData::Txt(text)) => {
                same(&record.name, owner) && text.strings().flatten().copied().eq(value.bytes())
            }
            (Expect::Cname { owner, target }, RData::Cname(name)) => {
                same(&record.name, owner) && same(name, target)
            }
            _ => false,
        });
    match found {
        true => Probed::Passed,
        false => Probed::Wrong(match expect {
            Expect::Txt { owner, .. } => {
                format!("the answer holds no TXT record with the value at {owner}")
            }
            Expect::Cname { owner, target } => {
                format!("the answer holds no CNAME at {owner} to {target}")
            }
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use dns_proto::{Message, Opcode, Record, Ttl, TxtData};
    use pipeline::{QueryContext, Relays, Response, Transport};
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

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
        let context = QueryContext::new(
            pipeline::PeerAddress::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)))
                .expect("not mapped"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
            Transport::Udp,
            1232,
            Relays::Ip {
                proxy_header: false,
                http: None,
            },
        );
        let mut out = Vec::new();
        assert_eq!(
            service.handle(&bytes, context, &mut out).await,
            Response::Answered
        );
    }

    /// Each way that the name servers of a zone are not known gives its own variant, with its
    /// words: a name server in the zone with no address, and a name server outside the zone while
    /// the server has no place for background work. A zone with no NS set at its apex does not
    /// read, so no served zone gives the third. Break: give the name server with no address the
    /// variant of an apex with no NS set.
    #[tokio::test]
    async fn the_name_servers_refuse_by_cause() {
        let soa = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n";
        let refused = |zones: &Arc<zone::Zones>, service: DnsService| {
            let zones = Arc::clone(zones);
            async move {
                servers_of(&service, &zones, "example-test", &[])
                    .await
                    .unwrap_err()
            }
        };

        let zones = zones_of(&format!("{soa}@ IN NS nowhere\nns IN A 192.0.2.1\n"));
        let service = DnsService::new().with_zones(Arc::clone(&zones));
        let error = refused(&zones, service).await;
        assert_eq!(
            error,
            Dns01NameServersError::NoAddress {
                name: String::from("nowhere.example.test."),
                zone: String::from("example-test"),
            }
        );
        assert_eq!(
            error.to_string(),
            "the name server nowhere.example.test. of zone example-test has no address"
        );

        // A cap of one resolution leaves no place for background work, so a lookup that has to
        // ask the forwarder is skipped before it asks. The forwarder never answers, so a lookup
        // that went out would end with no address rather than with no place.
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let forwarder = silent.local_addr().unwrap();
        let zones = zones_of(&format!("{soa}@ IN NS ns.example.net.\n"));
        let service = DnsService::new().with_zones(Arc::clone(&zones));
        service.reload(
            tadoru_core::Revision::new(2),
            pipeline::Settings {
                forwarding: pipeline::Forwarding::to(vec![pipeline::Upstream::udp([forwarder])]),
                max_resolutions: 1,
                zones: Arc::clone(&zones),
                ..service.settings()
            },
        );
        let error = refused(&zones, service).await;
        assert_eq!(
            error,
            Dns01NameServersError::NoRoom {
                name: String::from("ns.example.net."),
            }
        );
        assert_eq!(
            error.to_string(),
            "the server has no place for background work, so ns.example.net. was not looked up"
        );
    }

    /// The name servers of a zone come from its NS set, with the addresses that the server finds
    /// for itself, less those of `acme_dns01_skip`. Those lookups leave no row in the query log,
    /// where a client's query leaves one: the rows are those of the two client queries that come
    /// after the lookups, and no other. Break: record a row for a lookup of the NS set.
    #[tokio::test]
    async fn the_name_servers_come_from_the_ns_set_and_leave_no_row() {
        let dir = tempfile::tempdir().unwrap();
        // A debug build runs the store on a manual clock, and each read waits for a publication
        // that the test makes, so no read waits for the tick of the intake. A release build has no
        // manual clock: its reads wait for the tick, within the 30 seconds of `testing::rows`.
        #[cfg(debug_assertions)]
        let clock = query_log::flow::Manual::at(
            i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        );
        #[cfg(debug_assertions)]
        let telemetry =
            query_log::testing::store_on_disk_at(dir.path(), query_log::Privacy::STORE_ALL, &clock);
        #[cfg(not(debug_assertions))]
        let telemetry =
            query_log::testing::store_on_disk(dir.path(), query_log::Privacy::STORE_ALL);
        let published = || {
            #[cfg(debug_assertions)]
            query_log::testing::until_published(&telemetry.store, &clock);
        };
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
        assert_eq!(
            unknown,
            Err(Dns01NameServersError::NotHeld {
                zone: String::from("other-zone")
            })
        );
        // Two client queries after the lookups, the controls. The intake takes the items of the
        // feed in their order, and each publish holds every row taken before it, so a row of a
        // lookup would show beside the first control, and one that came late beside the second.
        ask(&service, "ns.example.test").await;
        published();
        let first = query_log::testing::rows(&telemetry.store, 1);
        ask(&service, "ns2.example.test").await;
        published();
        let names: Vec<Option<String>> = query_log::testing::rows(&telemetry.store, 2)
            .into_iter()
            .map(|row| row.name)
            .collect();
        assert_eq!(first.len(), 1, "the client's row alone");
        assert_eq!(
            names,
            [
                Some(String::from("ns2.example.test.")),
                Some(String::from("ns.example.test."))
            ],
            "the rows of the two clients alone"
        );
    }

    /// How the responder of a test answers: with AA or not, with these records, and truncated over
    /// UDP where `truncate` is set, so the full answer comes over TCP.
    #[derive(Clone, Default)]
    struct Answering {
        authoritative: bool,
        records: Vec<Record<'static>>,
        truncate: bool,
        /// The address that each query over UDP came from.
        sources: Vec<IpAddr>,
        /// Cut an answer over UDP that is longer than the size that its query offers, 512 where
        /// it offers none, as a server that keeps to RFC 6891 section 6.2.5 does.
        sized: bool,
        /// The size that each query over UDP offered, `None` where it had no OPT record.
        offers: Vec<Option<u16>>,
        /// How many queries came over TCP.
        over_tcp: usize,
    }

    /// The answer of `answering` to the query `bytes`, over UDP or not.
    fn answer(answering: &Answering, bytes: &[u8], udp: bool) -> Vec<u8> {
        let query = Message::parse(bytes).unwrap();
        let mut reply = Message::response_to(&query, 1232);
        reply.flags = reply.flags.with_authoritative(answering.authoritative);
        if udp && answering.truncate {
            reply.flags = reply.flags.with_truncated(true);
        } else {
            reply.answers = answering.records.clone();
        }
        let mut out = Vec::new();
        reply.write(&mut out).unwrap();
        let room = usize::from(query.effective_payload_size(u16::MAX));
        if udp && answering.sized && out.len() > room {
            reply.answers.clear();
            reply.flags = reply.flags.with_truncated(true);
            out.clear();
            reply.write(&mut out).unwrap();
        }
        out
    }

    /// A name server on loopback, over UDP and TCP on one port, that answers as `answering` says.
    async fn responder(answering: Arc<Mutex<Answering>>) -> u16 {
        // A port that the system gives for UDP can be taken for TCP, so another port is tried
        // where it is.
        let mut tries = 0;
        let (udp, port, tcp) = loop {
            let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = udp.local_addr().unwrap().port();
            match tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                Ok(tcp) => break (udp, port, tcp),
                Err(_) if tries < 50 => tries += 1,
                Err(error) => panic!("no port is free for both UDP and TCP: {error}"),
            }
        };
        let by_udp = Arc::clone(&answering);
        tokio::spawn(async move {
            let mut buffer = vec![0; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let answering = {
                    let mut answering = by_udp.lock().unwrap();
                    answering.sources.push(from.ip());
                    let offered = Message::parse(&buffer[..len])
                        .ok()
                        .and_then(|query| query.edns.map(|edns| edns.payload_size));
                    answering.offers.push(offered);
                    answering.clone()
                };
                let reply = answer(&answering, &buffer[..len], true);
                let _ = udp.send_to(&reply, from).await;
            }
        });
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = tcp.accept().await {
                let answering = {
                    let mut answering = answering.lock().unwrap();
                    answering.over_tcp += 1;
                    answering.clone()
                };
                tokio::spawn(async move {
                    let mut length = [0; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut bytes = vec![0; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut bytes).await.is_err() {
                        return;
                    }
                    let reply = answer(&answering, &bytes, false);
                    let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed).await;
                });
            }
        });
        port
    }

    fn txt(owner: &str, value: &str) -> Record<'static> {
        let mut data = vec![u8::try_from(value.len()).unwrap()];
        data.extend_from_slice(value.as_bytes());
        Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::Txt(TxtData::new(&data).unwrap().into_owned()),
        )
    }

    /// A probe passes on an answer with AA set that holds the exact TXT at the exact owner, or the
    /// exact CNAME, and over TCP after a truncated answer. It fails on an answer without AA, on
    /// another value or owner, and on an address that answers nothing.
    #[tokio::test]
    async fn a_probe_passes_on_the_exact_authoritative_answer_alone() {
        let answering = Arc::new(Mutex::new(Answering::default()));
        let port = responder(Arc::clone(&answering)).await;
        let probe = probe_with(UpstreamClient::new, port);
        let here = IpAddr::from(Ipv4Addr::LOCALHOST);
        let owner = "_acme-challenge.example.test.";
        let wanted = || Expect::Txt {
            owner: owner.to_owned(),
            value: String::from("the-value"),
        };
        let set = |authoritative: bool, records: Vec<Record<'static>>, truncate: bool| {
            *answering.lock().unwrap() = Answering {
                authoritative,
                records,
                truncate,
                ..Answering::default()
            };
        };

        set(true, vec![txt(owner, "the-value")], false);
        assert_eq!(probe.probe(here, wanted()).await, Probed::Passed);
        set(true, vec![txt(owner, "the-value")], true);
        assert_eq!(
            probe.probe(here, wanted()).await,
            Probed::Passed,
            "over TCP"
        );
        set(false, vec![txt(owner, "the-value")], false);
        let Probed::Wrong(why) = probe.probe(here, wanted()).await else {
            panic!("an answer without AA passed");
        };
        assert!(why.contains("AA"), "{why}");
        set(true, vec![txt(owner, "other-value")], false);
        assert!(matches!(
            probe.probe(here, wanted()).await,
            Probed::Wrong(_)
        ));
        set(true, vec![txt("other.example.test.", "the-value")], false);
        assert!(matches!(
            probe.probe(here, wanted()).await,
            Probed::Wrong(_)
        ));

        let alias = Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Cname(Name::from_text("_acme-challenge.challenges.example.org").unwrap()),
        );
        set(true, vec![alias], false);
        let cname = Expect::Cname {
            owner: owner.to_owned(),
            target: String::from("_acme-challenge.challenges.example.org."),
        };
        assert_eq!(probe.probe(here, cname).await, Probed::Passed);

        let closed = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_port = closed.local_addr().unwrap().port();
        drop(closed);
        let silent = probe_with(UpstreamClient::new, silent_port);
        assert!(matches!(
            silent.probe(here, wanted()).await,
            Probed::NoAnswer(_)
        ));
    }

    /// The node settings that `text` gives, read as a start reads `node.toml`.
    fn node_of(text: &str) -> settings::Node {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, text).unwrap();
        settings::Node::read(&path).unwrap()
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
            let Some(settings::AcmeChallenge::Dns01 { skip }) =
                node.acme().map(settings::Acme::challenge)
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

    /// A probe goes out from the addresses of `outbound_addresses`, as every other query does.
    #[tokio::test]
    async fn a_probe_goes_out_from_the_outbound_addresses() {
        let answering = Arc::new(Mutex::new(Answering {
            authoritative: true,
            ..Answering::default()
        }));
        let port = responder(Arc::clone(&answering)).await;
        let node = node_of("outbound_addresses = [\"127.0.0.2\"]\n");
        let server = settings::Server::default();
        let shared = Shared::default();
        let probe = probe_with(move || client_of(&server, &node, &shared), port);
        let wanted = Expect::Txt {
            owner: String::from("_acme-challenge.example.test."),
            value: String::from("the-value"),
        };
        let _ = probe.probe(IpAddr::from(Ipv4Addr::LOCALHOST), wanted).await;
        let sources = answering.lock().unwrap().sources.clone();
        assert_eq!(sources, [IpAddr::from([127, 0, 0, 2])]);
    }

    /// The probe offers `edns_upstream_payload`. At 512, a TXT answer of more
    /// than 512 bytes, cut over UDP by a server that keeps to the size offered, comes whole over
    /// TCP, and the probe passes. At 4096 the same answer comes whole over UDP.
    #[tokio::test]
    async fn a_probe_offers_the_setting_and_a_cut_answer_goes_on_over_tcp() {
        let owner = "_acme-challenge.example.test.";
        // Twenty values of one owner, as several orders of one name can leave: over 512 bytes.
        let mut records: Vec<Record<'static>> = (0..20)
            .map(|n| txt(owner, &format!("another-value-of-an-order-{n:02}")))
            .collect();
        records.push(txt(owner, "the-value"));
        for (size, over_tcp) in [(512u16, 1), (4096, 0)] {
            let answering = Arc::new(Mutex::new(Answering {
                authoritative: true,
                records: records.clone(),
                sized: true,
                ..Answering::default()
            }));
            let port = responder(Arc::clone(&answering)).await;
            let raw: settings::raw::Server =
                toml::from_str(&format!("edns_upstream_payload = {size}\n")).unwrap();
            let server =
                settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            let node = settings::Node::default();
            let shared = Shared::default();
            let probe = probe_with(move || client_of(&server, &node, &shared), port);
            let wanted = Expect::Txt {
                owner: owner.to_owned(),
                value: String::from("the-value"),
            };
            assert_eq!(
                probe.probe(IpAddr::from(Ipv4Addr::LOCALHOST), wanted).await,
                Probed::Passed,
                "{size}"
            );
            let answering = answering.lock().unwrap().clone();
            assert_eq!(answering.offers, [Some(size)], "{size}");
            assert_eq!(answering.over_tcp, over_tcp, "{size}");
        }
    }

    /// A TXT record split into strings holds the value they make together, and a record of class
    /// CH holds nothing for a question of class IN.
    #[test]
    fn a_txt_record_reads_as_its_strings_together_in_class_in() {
        let owner = "_acme-challenge.example.test.";
        let wanted = Expect::Txt {
            owner: owner.to_owned(),
            value: String::from("the-value"),
        };
        let question = Question {
            name: Name::from_text(owner).unwrap(),
            qtype: RecordType::TXT,
            qclass: Class::IN,
        };
        let reply_with = |record: Record<'static>| {
            let query = Message::query(1, Opcode::QUERY, question.clone());
            let mut reply = Message::response_to(&query, 1232);
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers = vec![record];
            reply
        };
        let split = Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::Txt(TxtData::new(b"\x04the-\x05value").unwrap().into_owned()),
        );
        assert_eq!(checked(&reply_with(split), &wanted), Probed::Passed);
        let mut chaos = txt(owner, "the-value");
        chaos.class = Class::CH;
        assert!(matches!(
            checked(&reply_with(chaos), &wanted),
            Probed::Wrong(_)
        ));
    }

    /// A probe counts against the budget of sockets of the run: with no place left, it sends no
    /// packet, and reads as no answer that names the budget.
    #[tokio::test]
    async fn a_probe_takes_its_socket_from_the_budget_of_the_run() {
        let answering = Arc::new(Mutex::new(Answering {
            authoritative: true,
            ..Answering::default()
        }));
        let port = responder(Arc::clone(&answering)).await;
        let node = node_of("# nothing\n");
        let server = settings::Server::default();
        let shared = Shared {
            sockets: resolver::SocketBudget::new(0),
            ..Shared::default()
        };
        let probe = probe_with(move || client_of(&server, &node, &shared), port);
        let wanted = Expect::Txt {
            owner: String::from("_acme-challenge.example.test."),
            value: String::from("the-value"),
        };
        let Probed::NoAnswer(why) = probe.probe(IpAddr::from(Ipv4Addr::LOCALHOST), wanted).await
        else {
            panic!("a probe with no socket left got an answer");
        };
        assert!(why.contains("socket"), "{why}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            answering.lock().unwrap().sources.is_empty(),
            "a packet went out"
        );
    }
}
